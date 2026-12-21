# SQLite → PostgreSQL replay migration drill

Date: 2026-12-21 (UTC+8). Scope: ADR-014 §10 / P2.0 final item.

## Result

PASS. The migration is an atomic, digest-verified, retryable whole-store copy
of every kernel table. It is intentionally not an online or incremental CDC
tool: the SQLite source must be quiescent for the duration of the migration.

## Protocol exercised

1. `SqliteEventStore::export_migration` opens one SQLite read transaction and
   reads streams, events, commands, decision evidence, audit records, outbox,
   resource locks, snapshots and policy revisions. Receipt/evidence/audit bytes
   and audit/outbox insertion order are preserved.
2. `PostgresEventStore::import_migration` opens one PostgreSQL transaction,
   requires a schema owner/superuser/BYPASSRLS role, refuses a non-empty target
   whose snapshot differs from the source, and inserts all rows in dependency
   order.
3. The target is re-exported inside the same transaction and its deterministic
   `migration_digest` must equal the source digest before commit. A mismatch or
   any constraint failure rolls back every insert.
4. Re-running against the identical target returns `already_migrated`.
5. PyO3 exposes `migrate_sqlite_to_postgres_json(sqlite_path, postgres_url)`;
   binding contract `adr-011-p2.0-migration-v8`.

## Evidence

- `crates/agentrsi-store-postgres/tests/pg_migration.rs`
  `pg_mig_01_sqlite_to_postgres_roundtrip_atomic_and_idempotent` — 1 passed:
  real SQLite→PostgreSQL migration with all table counts, exact export
  equality, digest equality, store API reads (events/head/receipt/outbox/
  resource lock/snapshot), idempotent re-run, non-empty different target
  refused, and forced duplicate-event failure rolled the target back to empty.
- Live Python E2E using the v8 binding: a SQLite `KernelSession` committed a
  task for `tenant-a`; `migrate_sqlite_to_postgres_json` returned
  `{"status":"migrated", "commands":1, "events":1, "outbox":1,
  "streams":1, "snapshots":0, "audit_records":0, ...}` with identical
  source/target digest `4dd708cd10a10747f41fda77e6ee8b39081b0bb66a97abe3526274135b724e1a`;
  a second call returned `already_migrated`; the reopened PostgreSQL session's
  state, event list, outbox and audit read matched the SQLite session.
- Local gates: 135 Rust / 22 SQLite / 19 PostgreSQL / 1 live Python PostgreSQL
  session smoke / 99 Python (7 skipped); shadow report zero divergence;
  canonical digest `9608943e7eddb25292829af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2` matches.

## Limits

- Whole-store, single-transaction migration: suitable for cutover with a
  quiesced source; not a zero-downtime double-write or change-data-capture tool.
- Targets must be empty or already identical; migrations never merge partial
  target data. A failed attempt rolls back and is safe to retry from the start.
- The migration role requirement is deliberate: the restricted `agentrsi_app`
  role cannot verify every tenant and is refused.
