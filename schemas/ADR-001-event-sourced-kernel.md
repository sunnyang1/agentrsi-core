# ADR-001: Event-sourced single-writer kernel

- Status: Accepted (scoped to first implementation iteration)
- Decision: Rust kernel owns `decide`/`fold`/`verify`. Python/FastAPI/LLM remain clients.
- Domain events are the only authoritative facts. Current state, dashboards and
  projections are rebuildable read models.
- `decide` and `fold` are synchronous pure functions; they never perform IO or
  append events. Persistence is exclusively the runtime's responsibility.
- Rejected decisions produce no domain events; they may emit a typed
  `GovernanceDecisionRecorded` audit record committed atomically with the
  (empty) domain event set.

Consequences: one authoritative writer; deterministic replay; no double-side-effect
window during migration.
