# ADR-006: Domain rejection and independent audit stream

- Status: Accepted
- Decision: A rejected `decide` produces zero domain events. It may emit one
  typed `GovernanceDecisionRecorded` / `RejectedAttempt` audit record containing
  command_hash, stream_id, expected_version, policy_ref, gate_id, rejection_code
  and decision_hash. Audit records are committed atomically with the (empty)
  domain event set into `audit:<engine_id>`.
- The task stream never records a rejected attempt as a task status fact.

Consequences: failed operations are explainable without polluting the
authoritative task history; audit consumers must join two streams.
