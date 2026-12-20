# ADR-007: Cross-stream Saga and cascading cancellation

- Status: Accepted
- Decision: One append modifies one domain stream. Cascading cancellation is
  a deterministic Process Manager: `CancelTaskTree` derives a stable
  `cancellation_plan_id` from the task-tree projection, emits one `CancelTask`
  per target, and all events share `correlation_id` / `causation_id`.
- The Saga records completed, conflicted and failed branches. No global lock
  and no recursive cross-stream mutation is permitted.
- Sync boundaries: resource stream `expected_version` and `head_hash` are
  recorded explicitly by the runtime; the kernel never mutates it implicitly.

Consequences: cross-stream semantics are explicit and replayable; partial
failure is a first-class state rather than a hidden exception.
