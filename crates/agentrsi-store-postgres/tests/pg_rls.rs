//! PostgreSQL row-level tenant isolation tests (ADR-014).
//! AR-PG-RLS-01 .. AR-PG-RLS-04.

mod common;

use agentrsi_store::EventStore;
use agentrsi_types::*;
use common::*;
use postgres::error::SqlState;

fn tenant(id: &str) -> TenantId {
    TenantId::from_verified(id)
}

fn tenant_request(tenant_id: &str, stream: &StreamId, cmd: &str, audit: &str) -> AppendRequest {
    let event = event_for_tenant(
        tenant_id,
        stream,
        1,
        cmd,
        created_payload("x"),
        None,
        &format!("evt-{tenant_id}-{cmd}"),
    );
    let mut req = accepted_request(stream, tenant_id, "planner", cmd, 0, vec![event]);
    req.audit_records = vec![audit_record(
        audit,
        stream,
        req.decision_hash,
        "2033-03-03T03:03:03Z",
    )];
    req
}

fn seed_two_tenants(db: &TestDb) -> (StreamId, StreamId) {
    let owner = db.store();
    let stream_a = StreamId::task("pg-rls-a");
    let stream_b = StreamId::task("pg-rls-b");
    owner
        .append(tenant_request("tenant-a", &stream_a, "cmd-a", "audit-a"))
        .unwrap();
    owner
        .append(tenant_request("tenant-b", &stream_b, "cmd-b", "audit-b"))
        .unwrap();
    (stream_a, stream_b)
}

#[test]
fn pg_rls_01_app_role_cannot_read_or_write_other_tenant_rows_even_with_raw_sql() {
    let db = TestDb::new("rls01");
    let (stream_a, stream_b) = seed_two_tenants(&db);
    let mut app = db.app_client();

    // Role attributes: not superuser, cannot bypass RLS.
    let owner = db.owner_client();
    let mut owner = owner;
    let role = owner
        .query_one(
            "SELECT rolsuper, rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname = 'agentrsi_app'",
            &[],
        )
        .unwrap();
    assert!(!role.get::<_, bool>(0));
    assert!(!role.get::<_, bool>(1));
    assert!(!role.get::<_, bool>(2));

    // Without the tenant setting the app role sees zero rows in every
    // tenant-scoped table (fail-closed: NULL predicate is not true).
    for table in [
        "agentrsi_streams",
        "agentrsi_events",
        "agentrsi_commands",
        "agentrsi_decision_evidence",
        "agentrsi_audit_records",
        "agentrsi_snapshots",
    ] {
        let count: i64 = app
            .query_one(&format!("SELECT COUNT(*) FROM {table}"), &[])
            .unwrap()
            .get(0);
        assert_eq!(count, 0, "{table} must hide rows without tenant setting");
    }

    // Empty tenant setting behaves like unset.
    app.execute("SELECT set_config('agentrsi.tenant', '', false)", &[])
        .unwrap();
    let count: i64 = app
        .query_one("SELECT COUNT(*) FROM agentrsi_streams", &[])
        .unwrap()
        .get(0);
    assert_eq!(count, 0);

    // Tenant-a scope: only tenant-a rows visible, even with a raw query that
    // has no WHERE clause.
    app.execute(
        "SELECT set_config('agentrsi.tenant', 'tenant-a', false)",
        &[],
    )
    .unwrap();
    let visible: Vec<String> = app
        .query(
            "SELECT stream_id FROM agentrsi_streams ORDER BY stream_id",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(visible, vec![stream_a.as_str().to_string()]);
    let events: i64 = app
        .query_one("SELECT COUNT(*) FROM agentrsi_events", &[])
        .unwrap()
        .get(0);
    assert_eq!(events, 1);
    // Explicitly asking for tenant-b's stream still returns nothing.
    let hidden = app
        .query_opt(
            "SELECT stream_id FROM agentrsi_streams WHERE tenant_id = 'tenant-b' AND stream_id = $1",
            &[&stream_b.as_str()],
        )
        .unwrap();
    assert!(hidden.is_none());

    // Raw INSERT for another tenant fails the WITH CHECK policy.
    let denied = app
        .execute(
            "INSERT INTO agentrsi_streams (tenant_id, stream_id, stream_type, current_version, head_hash) VALUES ('tenant-b', 'task:pg-rls-forged', 'task', 0, $1)",
            &[&"0".repeat(64)],
        )
        .unwrap_err();
    assert_eq!(
        denied.code(),
        Some(&SqlState::INSUFFICIENT_PRIVILEGE),
        "unexpected insert error: {denied}"
    );
    let forged: i64 = owner
        .query_one(
            "SELECT COUNT(*) FROM agentrsi_streams WHERE stream_id = 'task:pg-rls-forged'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(forged, 0);

    // Raw INSERT with no tenant setting also fails closed.
    app.execute("SELECT set_config('agentrsi.tenant', '', false)", &[])
        .unwrap();
    let denied = app
        .execute(
            "INSERT INTO agentrsi_streams (tenant_id, stream_id, stream_type, current_version, head_hash) VALUES ('tenant-a', 'task:pg-rls-unset', 'task', 0, $1)",
            &[&"0".repeat(64)],
        )
        .unwrap_err();
    assert_eq!(denied.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));

    // Under tenant-a scope, an UPDATE aimed at tenant-b's row is filtered out
    // by the USING clause and affects zero rows (cannot tamper cross-tenant).
    app.execute(
        "SELECT set_config('agentrsi.tenant', 'tenant-a', false)",
        &[],
    )
    .unwrap();
    let updated = app
        .execute(
            "UPDATE agentrsi_streams SET head_hash = $1 WHERE stream_id = $2",
            &[&"f".repeat(64), &stream_b.as_str()],
        )
        .unwrap();
    assert_eq!(updated, 0);
    let b_head: String = owner
        .query_one(
            "SELECT head_hash FROM agentrsi_streams WHERE stream_id = $1",
            &[&stream_b.as_str()],
        )
        .unwrap()
        .get(0);
    assert_ne!(b_head, "f".repeat(64));

    // Append-only tables cannot be updated or deleted even by the app role.
    for sql in [
        "UPDATE agentrsi_events SET event_type = 'tampered'",
        "DELETE FROM agentrsi_streams",
        "DELETE FROM agentrsi_audit_records",
    ] {
        let err = app.execute(sql, &[]).unwrap_err();
        let db_err = err.as_db_error().expect("db error");
        assert!(
            db_err.message().contains("permission denied"),
            "expected permission denied for `{sql}`, got {db_err:?}"
        );
    }
}

#[test]
fn pg_rls_02_store_api_under_app_role_is_tenant_scoped() {
    let db = TestDb::new("rls02");
    let app = db.app_store();
    let stream_a = StreamId::task("pg-rls02-a");
    let stream_b = StreamId::task("pg-rls02-b");
    let req_a = tenant_request("tenant-a", &stream_a, "cmd-a", "audit-a");
    let req_b = tenant_request("tenant-b", &stream_b, "cmd-b", "audit-b");
    let receipt_a = app.append(req_a.clone()).unwrap();
    let receipt_b = app.append(req_b.clone()).unwrap();
    assert_eq!(receipt_a.tenant, tenant("tenant-a"));
    assert_eq!(receipt_b.tenant, tenant("tenant-b"));

    // Same stream id cannot be read across tenants; own tenant reads work.
    let other = StreamId::task("pg-rls02-a");
    assert!(app
        .read_stream(&tenant("tenant-b"), &other, StreamVersion::ZERO, 100)
        .unwrap()
        .is_empty());
    assert_eq!(
        app.read_stream(&tenant("tenant-a"), &stream_a, StreamVersion::ZERO, 100)
            .unwrap()
            .len(),
        1
    );
    assert!(app.head(&tenant("tenant-b"), &stream_a).unwrap().is_none());
    assert!(app.head(&tenant("tenant-a"), &stream_a).unwrap().is_some());

    // Command receipt and decision evidence are invisible across tenants.
    let cmd_a = CommandId::from_verified("cmd-a");
    assert!(app
        .command_record(&tenant("tenant-a"), &cmd_a)
        .unwrap()
        .is_some());
    assert!(app
        .command_record(&tenant("tenant-b"), &cmd_a)
        .unwrap()
        .is_none());
    assert!(app
        .decision_evidence(&tenant("tenant-a"), &cmd_a)
        .unwrap()
        .is_some());
    assert!(app
        .decision_evidence(&tenant("tenant-b"), &cmd_a)
        .unwrap()
        .is_none());

    // Tenant-scoped audit listing only returns the active tenant's records.
    let audits_a = app.audit_records_for(&tenant("tenant-a")).unwrap();
    assert_eq!(audits_a.len(), 1);
    assert_eq!(audits_a[0].audit_id.as_str(), "audit-a");
    let audits_b = app.audit_records_for(&tenant("tenant-b")).unwrap();
    assert_eq!(audits_b.len(), 1);
    assert_eq!(audits_b[0].audit_id.as_str(), "audit-b");
    // The engine-global listing carries no tenant argument; under the app
    // role RLS fails closed and returns nothing (documented in ADR-014).
    assert!(app.audit_records().unwrap().is_empty());

    // Snapshots are tenant-scoped as well.
    app.save_snapshot(
        &tenant("tenant-a"),
        &stream_a,
        StreamVersion(1),
        1,
        b"state-a",
        Hash256::from_bytes([4; 32]),
        receipt_a.head_hash,
        "v1",
    )
    .unwrap();
    assert!(app
        .load_snapshot(&tenant("tenant-a"), &stream_a)
        .unwrap()
        .is_some());
    assert!(app
        .load_snapshot(&tenant("tenant-b"), &stream_a)
        .unwrap()
        .is_none());

    // Idempotent replay is also tenant-scoped: the same command id under
    // tenant-b is a distinct command, not a replay of tenant-a's receipt.
    let stream_b2 = StreamId::task("pg-rls02-b2");
    let req_b_same_cmd = tenant_request("tenant-b", &stream_b2, "cmd-a", "audit-b2");
    let receipt_b2 = app.append(req_b_same_cmd).unwrap();
    assert!(!receipt_b2.replay_from_cache);
    assert_eq!(receipt_b2.tenant, tenant("tenant-b"));
    assert_eq!(receipt_b2.stream_id, stream_b2);
    assert_eq!(receipt_b2.version, StreamVersion(1));
    // Tenant-a's receipt for the same command id is untouched.
    let receipt_a_again = app
        .command_record(&tenant("tenant-a"), &cmd_a)
        .unwrap()
        .unwrap();
    assert_eq!(receipt_a_again.stream_id, stream_a);
    assert_eq!(receipt_a_again.tenant, tenant("tenant-a"));
    // Replaying tenant-b's command id on a different stream in the same
    // tenant is still a conflict, proving the namespace is per tenant.
    let stream_b3 = StreamId::task("pg-rls02-b3");
    let req_b3_conflict = tenant_request("tenant-b", &stream_b3, "cmd-a", "audit-b3");
    assert!(matches!(
        app.append(req_b3_conflict),
        Err(AppendError::DuplicateCommandDifferentPayload)
    ));
}

#[test]
fn pg_rls_03_owner_connection_bypasses_rls_but_rust_checks_still_isolate() {
    let db = TestDb::new("rls03");
    let (_stream_a, _stream_b) = seed_two_tenants(&db);
    let owner = db.store();
    let app = db.app_store();

    // Owner scope lists every tenant's audit records (2); app role sees none
    // without a tenant setting and one per tenant with it.
    assert_eq!(owner.audit_records().unwrap().len(), 2);
    assert!(app.audit_records().unwrap().is_empty());
    assert_eq!(app.audit_records_for(&tenant("tenant-a")).unwrap().len(), 1);

    // Even on the owner connection the store API enforces tenant scoping.
    let stream = StreamId::task("pg-rls03-occ");
    let req = tenant_request("tenant-a", &stream, "cmd-occ", "audit-occ");
    owner.append(req).unwrap();
    assert!(owner
        .read_stream(&tenant("tenant-b"), &stream, StreamVersion::ZERO, 100)
        .unwrap()
        .is_empty());
    assert!(owner.head(&tenant("tenant-b"), &stream).unwrap().is_none());

    // A foreign-tenant event is rejected by the store's Rust-level check.
    let foreign = event_for_tenant(
        "tenant-b",
        &stream,
        2,
        "cmd-foreign",
        claimed_payload("agent-a"),
        Some((
            EventId::from_verified("evt-tenant-a-cmd-occ"),
            owner
                .head(&tenant("tenant-a"), &stream)
                .unwrap()
                .unwrap()
                .head_hash,
        )),
        "evt-foreign",
    );
    let foreign_req = accepted_request(
        &stream,
        "tenant-a",
        "planner",
        "cmd-foreign",
        1,
        vec![foreign],
    );
    assert!(matches!(
        owner.append(foreign_req),
        Err(AppendError::InvalidChain)
    ));
}

#[test]
fn pg_rls_04_missing_tenant_setting_and_inserts_fail_closed() {
    let db = TestDb::new("rls04");
    let _ = seed_two_tenants(&db);
    let mut app = db.app_client();

    // Rejected-command audit rows are also protected: without tenant setting
    // nothing is visible and a raw tenant-scoped audit insert is denied.
    let err = app
        .execute(
            "INSERT INTO agentrsi_audit_records (tenant_id, audit_id, stream_id, engine_id, sequence, decision_hash, command_hash, policy_hash, record_bytes, record_hash, previous_hash, recorded_at) VALUES ('tenant-a', 'audit-forged', 'task:x', 'g', 99, 'd', 'c', 'p', $1, 'r', 'h', 't')",
            &[&b"{}".to_vec()],
        )
        .unwrap_err();
    assert_eq!(err.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));

    // A transaction-local tenant setting lasts only for its own implicit
    // transaction, so a subsequent statement sees the unset (fail-closed) state.
    app.query(
        "SELECT set_config('agentrsi.tenant', 'tenant-a', true)",
        &[],
    )
    .unwrap();
    let visible: i64 = app
        .query_one("SELECT COUNT(*) FROM agentrsi_streams", &[])
        .unwrap()
        .get(0);
    assert_eq!(visible, 0);
}
