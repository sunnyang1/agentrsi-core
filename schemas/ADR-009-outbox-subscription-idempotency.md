# ADR-009: Outbox and subscription idempotency

- Status: Accepted
- Decision: Outbox rows are committed in the same transaction as events and
  audit records. Publishing is at-least-once; consumers deduplicate by
  `message_id`. Subscription checkpoints are rebuildable projection state,
  never domain facts.
- Re-delivery of the same `message_id` must not change any projection. Tests
  cover repeated publish, out-of-order subscription and recovery after a
  simulated crash between commit and publish.

Consequences: no exactly-once claim; duplicates are handled at the boundary.
