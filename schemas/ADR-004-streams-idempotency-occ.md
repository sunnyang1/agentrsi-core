# ADR-004: Streams, idempotency and optimistic concurrency

- A single append modifies one domain stream. Audit and outbox records are
  committed in the same transaction as the events.
- `expected_version` implements optimistic concurrency. Competing appends at
  the same version: exactly one succeeds; others get `VersionConflict`.
- A repeated `command_id` with the same `request_hash` returns the original
  receipt (idempotent retry). Different payload for the same command id is
  `DuplicateCommandDifferentPayload`.
- Cross-stream operations use explicit Saga/Process Manager flows with shared
  `correlation_id`/`causation_id`; no global lock.
- Resource ownership is derived from `resource:<id>` streams; in-memory locks
  are only a cache.

Consequences: single-stream strong consistency; explicit cross-stream
semantics; crash recovery and duplicate delivery are testable.
