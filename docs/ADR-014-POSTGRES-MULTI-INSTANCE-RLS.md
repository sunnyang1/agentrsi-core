# ADR-014: PostgreSQL multi-instance store with row-level tenant isolation

- **Status:** Accepted (implemented in `agentrsi-store-postgres`)
- **Date:** 2026-12-20
- **Related:** blueprint §11 (persistence), §15 (security), RG5; ADR-011; `docs/THREAT_MODEL.md` (Information disclosure / PostgreSQL residual), `crates/agentrsi-store-sqlite`

## Context

The authoritative kernel currently ships an in-memory store and a single-writer
SQLite store (`agentrsi-store-sqlite`: one `Connection` behind a mutex, WAL).
That is enough for the single-node reference deployment but leaves two
blueprint R5 items open: **PostgreSQL multi-instance deployment** and
**database-enforced row-level tenant permissions**. `docs/THREAT_MODEL.md`
records "PostgreSQL 行级权限尚未实现" as a residual risk.

SQLite isolated tenants by composite `(tenant_id, ...)` keys plus Rust-side
checks. A multi-instance PostgreSQL deployment needs the same store contract
across independent processes/connections, and a second, database-level
boundary that still holds if an application query forgets its tenant filter.

## Decision

### 1. Separate crate, explicit schema install

`crates/agentrsi-store-postgres` is a root-workspace member since P2.0
(promoted from standalone so `agentrsi-py` can depend on it;
`crates/agentrsi-store-sqlite` remains a standalone workspace) and depends on
`postgres` 0.19 (rust-postgres, sync client, `default-features = false`). Its
live-database test targets require the `postgres-integration` Cargo feature, so
ordinary workspace test jobs do not need a database server.

- `PostgresEventStore::connect(url)` connects and **validates** the installed
  schema version; it never migrates implicitly. If the version row is missing
  or different from `SCHEMA_VERSION = 3`, the call fails with
  `PostgresStoreError::Schema`.
- `install_schema(&mut Client)` creates the schema version 3 objects (upgrading
  v2 outbox rows with tenant/lease columns), row-level security policies, the restricted `agentrsi_app` role and its
  grants. It is idempotent and must be run by the schema owner / migration
  role (a role allowed to `CREATE ROLE`, `ALTER TABLE`, `GRANT`).
- Tables are prefixed `agentrsi_` so the database can be shared:
  `agentrsi_schema`, `agentrsi_streams`, `agentrsi_events`,
  `agentrsi_commands`, `agentrsi_decision_evidence`, `agentrsi_audit_records`,
  `agentrsi_outbox`, `agentrsi_resource_locks`, `agentrsi_snapshots`,
  `agentrsi_policy_revisions`.
- Column names, primary keys, uniqueness and nullability mirror the SQLite
  store: streams/events/commands/decision_evidence/audit_records/snapshots are
  keyed by `(tenant_id, ...)`; `agentrsi_outbox` is keyed by
  `(tenant_id, message_id)` with an explicit lease owner;
  `agentrsi_resource_locks` is engine-global. `agentrsi_audit_records` and
  `agentrsi_outbox` add `ord BIGSERIAL` to preserve the insertion order SQLite
  gets from `rowid`. Blobs are `BYTEA`, versions are `BIGINT`, hashes are hex
  `TEXT`.

### 2. Row-level security on every tenant-scoped table

For `agentrsi_streams`, `agentrsi_events`, `agentrsi_commands`,
`agentrsi_decision_evidence`, `agentrsi_audit_records` and
`agentrsi_snapshots`:

```sql
ALTER TABLE agentrsi_streams ENABLE ROW LEVEL SECURITY;
ALTER TABLE agentrsi_streams FORCE ROW LEVEL SECURITY;
CREATE POLICY agentrsi_tenant ON agentrsi_streams
  USING (tenant_id = current_setting('agentrsi.tenant', true))
  WITH CHECK (tenant_id = current_setting('agentrsi.tenant', true));
```

- The tenant setting is transaction-local: every tenant-scoped store operation
  runs `SELECT set_config('agentrsi.tenant', $tenant, true)` inside its
  transaction before any DML.
- When the setting is missing or empty the predicate is `NULL` (not true):
  `SELECT` returns no rows and `INSERT`/`UPDATE` fail the `WITH CHECK`
  (fail-closed, no silent pass).
- `install_schema` creates `agentrsi_app` with `NOLOGIN NOSUPERUSER
  NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS` and grants only the DML each
  table needs: `SELECT, INSERT` on events/commands/decision_evidence/
  audit_records (append-only), `SELECT, INSERT, UPDATE` on streams/outbox/
  resource_locks/snapshots, `USAGE, SELECT` on its sequences and `USAGE` on
  schema `public`.
- **PostgreSQL bypass rules are respected, not papered over:** superusers and
  table owners bypass RLS (and `FORCE` only affects the owner's normal
  operation, never superusers). Production must therefore connect as
  `agentrsi_app` (or a login role that is a member of it) — running the
  application as the schema owner or superuser gets the Rust-level tenant
  checks but not the database boundary, and is recorded as a residual risk.
- Engine-global listings (`audit_records()`, `outbox()`,
  `resource_state(s)`) keep their trait signatures. `audit_records()` is an
  operator/owner-scope read; under `agentrsi_app` RLS hides unset-tenant rows,
  so per-tenant audit reads use `audit_records_for(&TenantId)`.

### 3. Multi-instance append is one transaction with advisory locks

`append` runs in a single `READ COMMITTED` transaction:

1. `set_config('agentrsi.tenant', request.tenant, true)`.
2. `pg_advisory_xact_lock(key)` for `("stream", tenant, stream_id)`; key is the
   first 8 bytes (big-endian) of `SHA-256("agentrsi.pg.lock\0" || part)`
   over length-prefixed parts. All appenders to one stream across all
   instances serialize on this lock.
3. Advisory locks for every `resource_id` in `request.resource_updates`,
   acquired in sorted key order (deadlock-free) before validation.
4. Validation and writes identical to the SQLite contract: command
   idempotency lookup precedes version validation; `expected_version` OCC;
   V2 schema check; event chain/previous-hash/previous-event-id checks;
   `task.created` only at version 1; record-id collision rules; resource
   version monotonicity; per-stream audit sequence and hash chain; outbox
   payload equality; command receipt + decision evidence.
5. Any `Err` drops the transaction (rollback); only a fully validated commit
   becomes visible. A constraint violation maps to `AppendError::Conflict`;
   other database errors map to `StorageUnavailable` (never an empty result).

Command receipts stay tenant-scoped via `(tenant_id, command_id)`; identical
retries return the stored receipt with `replay_from_cache = true`; a reused
command id with a different request returns
`DuplicateCommandDifferentPayload`.

### 4. Fault semantics

Reads never degrade into `Ok(None)`/`Ok(vec![])` on storage faults: malformed
JSON in `envelope_bytes`/`record_bytes`/`payload_bytes` and invalid hashes
return `InvalidChain`/`Other`; database errors return `StorageUnavailable`
(constraint violations `Conflict`). `command_record` distinguishes "unknown
command" (`Ok(None)`) from storage error. Locks use a poisoned-mutex error.

### 5. Tests and verification

- `tests/*` requires a live PostgreSQL server via
  `AGENTRSI_POSTGRES_TEST_URL` (e.g. `postgresql://postgres@127.0.0.1:5432/postgres`);
  with the variable unset the suite fails loudly instead of skipping.
- Each test creates and drops its own database, installs the schema, then
  connects. Tests cover: store contract parity (reads, invalid requests,
  collisions, receipts/evidence/audit chain), atomic rollback on injected
  constraint failures, concurrent multi-connection appenders and idempotent
  replay, tenant isolation through the store API, RLS as `agentrsi_app`
  (raw SQL cross-tenant `SELECT`/`INSERT` denied, missing tenant setting sees
  zero rows and cannot write, owner vs app role difference), multi-instance
  visibility across separate connections (second instance reads the first's
  committed events and head), read-fault semantics, schema version refusal and
  snapshot round-trip.
- CI adds a `postgres` service container and runs the crate's tests against
  it; the root workspace and SQLite jobs are unchanged.

### 6. Implementation record (2026-12-21)

- Crate: `crates/agentrsi-store-postgres` (root-workspace member since P2.0, `NoTls`,
  `postgres 0.19.15` / `tokio-postgres 0.7.19` / `postgres-protocol 0.6.13`
  after RUSTSEC-2026-0178/0179/0180 remediation, ADR-015).
- Test suites: `pg_store_contract` (4), `pg_atomicity` (4: seven-table
  rollback injection, multi-instance concurrent append/replay, per-stream
  audit chain/rollback safety, reconnect durability across instances),
  `pg_rls` (4: raw SQL cross-tenant denial, store-API tenant scoping under
  `agentrsi_app`, owner-connection bypass paired with Rust checks, missing
  tenant setting fail-closed), `pg_faults` (3: schema install/version refusal,
  corrupt rows, missing tables) — **15 passed, 0 failed** against a local
  PostgreSQL 16.2 instance on Windows (`AGENTRSI_POSTGRES_TEST_URL=
  postgresql://postgres@127.0.0.1:55432/postgres`).
- `install_schema` creates the cluster-wide `agentrsi_app` role tolerantly
  (`duplicate_object`/`unique_violation` inside the `IF NOT EXISTS` block) so
  concurrent schema installs in sibling databases cannot race.
- `audit_records_for(&TenantId)` now filters by `tenant_id = $1` in SQL in
  addition to RLS, so owner/superuser connections cannot leak other tenants'
  audit records through the tenant-scoped API; the engine-global
  `audit_records()` intentionally returns empty under `agentrsi_app` (RLS).
- `Cargo.toml` path dependencies declare `version = "0.1.0"` so cargo-deny's
  wildcard ban passes; workspace MSRV is now 1.89 (forced by rusqlite 0.41 /
  libsqlite3-sys 0.39 per ADR-015).
- CI job `postgres-store` (ubuntu-latest, `postgres:16` service with trust
  auth) runs the crate's full suite; the `test` matrix additionally runs
  `fmt --check` and `clippy -D warnings` for the standalone manifest.

## 7. P2.0 progress: tenant-scoped audit API (2026-12-21)

- `EventStore::audit_records_for(&TenantId)` is now part of the store trait
  and is implemented by the memory, SQLite and PostgreSQL backends. The
  PostgreSQL implementation keeps the explicit `tenant_id = $1` predicate in
  addition to RLS.
- PyO3 exports `KernelSession.audit_records_for_json(tenant)`; Python
  `KernelAuthority.audit_records(tenant=None)` selects it when a tenant is
  supplied and retains the global operator read otherwise.
- Binding contract version is `adr-011-p2.0-tenant-audit-v5`.
- Still open for full P2.0 acceptance: PostgreSQL authoritative PyO3/service
  host integration, a trusted tenant-aware outbox consumer, and
  SQLite→PostgreSQL replay migration.

## 8. P2.0 progress: PostgreSQL authoritative PyO3 session (2026-12-21)

- `KernelSession` accepts `postgres_url` (schema must already be installed)
  as a mutually exclusive alternative to `db_path`; the store backend wraps
  `PostgresEventStore` through the same `EventStore` trait and atomic
  `append` contract as SQLite/memory.
- Python `KernelAuthority` accepts `postgres_url=` or
  `ADLRSI_KERNEL_POSTGRES_URL`; production configuration requires exactly one
  of SQLite/PostgreSQL, plus keyring and signing key. Binding contract version
  is `adr-011-p2.0-postgres-session-v6`.
- The vertical path exposed and fixed a PostgreSQL-only bug: `read_stream`
  cast `usize::MAX` (the session's unlimited read) to `i64` = -1, which
  PostgreSQL rejects as a negative `LIMIT`. It now clamps to `i64::MAX`.
- CI: the `test` matrix runs clippy with `postgres-integration`; the
  `postgres-store` job runs the feature-gated store suites (16 tests), builds
  the PyO3 binding, installs the schema with the `install_schema` example and
  runs the live Python session smoke test. That smoke test commits the same
  stream id under two tenants, reopens the session and reads both streams.
- The standalone PostgreSQL `Cargo.lock` was removed; SBOM generation now
  reads the root workspace lock and the standalone SQLite lock. SBOM and
  signed release-manifest drill evidence were regenerated.
- Still open for full P2.0 acceptance: a trusted tenant-aware outbox consumer
  and SQLite→PostgreSQL replay migration.

## 9. P2.0 progress: tenant-aware outbox consumer (2026-12-21)

- `OutboxMessage.tenant` is explicit and persisted. Schema version 3 keys
  outbox rows by `(tenant_id, message_id)` and adds `claimed_by`; SQLite uses
  `user_version = 3`. Legacy v2 outbox rows are migrated only when tenant
  ownership is unambiguous (one stream owner or one tenant prefix); otherwise
  they are parked under the empty tenant.
- The `EventStore` trait exposes `outbox_for`, `claim_outbox`, `ack_outbox` and
  `fail_outbox`. Memory, SQLite and PostgreSQL share lease/ack/fail semantics;
  PostgreSQL claims with `FOR UPDATE SKIP LOCKED`.
- `agentrsi_runtime::OutboxConsumer` leases a tenant batch, delegates delivery
  to a handler, acknowledges success and releases failures for retry.
- PyO3 exports `outbox_for_json`, `claim_outbox_json`, `ack_outbox` and
  `fail_outbox`; `KernelAuthority.outbox(tenant=None)` exposes the tenant read.
  Binding contract version is `adr-011-p2.0-outbox-v7`.
- Tests cover memory consumer lifecycle, SQLite/PostgreSQL tenant lease
  isolation and v2→v3 outbox migrations. Remaining P2.0 work is the
  SQLite→PostgreSQL replay migration.

## 10. P2.0 completion: SQLite→PostgreSQL replay migration (2026-12-21)

- `SqliteEventStore::export_migration` reads every kernel table in one read
  transaction into a `StoreMigrationData` snapshot: streams, events, commands,
  decision evidence, audit records, outbox, resource locks, snapshots and
  policy revisions. Raw bytes and audit/outbox insertion order are preserved.
- `PostgresEventStore::import_migration` is one PostgreSQL transaction. It
  refuses a non-empty target whose content differs from the source, copies all
  rows, re-exports the target and compares a deterministic digest before
  committing. Re-running against an identical target returns `already_migrated`.
  Any insert or verification failure rolls the whole import back.
- The migration connection must be the schema owner, superuser or hold
  BYPASSRLS because it must read and verify all tenants. The application role
  cannot run it.
- PyO3 exports `migrate_sqlite_to_postgres_json(sqlite_path, postgres_url)`;
  binding contract version is `adr-011-p2.0-migration-v8`.
- Evidence: `pg_mig_01_sqlite_to_postgres_roundtrip_atomic_and_idempotent`
  performs the real SQLite→PostgreSQL migration, exact export comparison,
  idempotent re-run, non-empty target refusal and forced-failure rollback.
  The live Python E2E migrated a SQLite KernelSession stream and compared
  state, events, audit and outbox with PostgreSQL. Local gates: 135 Rust /
  22 SQLite / 19 PostgreSQL / 99 Python (7 skipped).

## Consequences

- Positive: authoritative store works across multiple application instances;
  tenant isolation is enforced twice (Rust checks + RLS); schema/app-role
  setup is explicit and reviewable; failures remain fail-closed.
- Costs: CI needs a PostgreSQL service; local tests need a server (the
  `pgserver` tool or Docker); `audit_records()` semantics depend on the
  connection role.
- Residual risks: RLS is bypassed by superuser/owner connections (deploy as
  `agentrsi_app`); advisory locks assume one primary (hot standby failover is
  the operational model, not active-active multi-primary); no SQLite→PostgreSQL
  data migration is provided (rebuild by replaying events); TLS is not
  configured by this crate (use a TLS-terminating proxy or extend the client
  connector); `agentrsi_app` credential provisioning is deployment-specific.
