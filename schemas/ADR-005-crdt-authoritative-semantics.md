# ADR-005: CRDT authoritative merge semantics

- Status: Accepted
- Decision: `CRDTState.merge` from `adl_lite/crdt.py` is the single authoritative
  CRDT join. It is a pointwise maximum over four fields: `status` (lattice
  order PROVISIONAL=1 < FORKED=2 < VALIDATED=3 < DEPRECATED=4 < ARCHIVED=5),
  `confidence`, `validator_count`, `evidence_count`.
- Python float confidence is converted to `Confidence` fixed point via the
  single `from_f64_clamped` rule (ADR-003).
- The legacy chain merge (`merge_event_chains`) is read-only compatible: it
  deduplicates by `event_id`, resolves duplicates by the later timestamp, and
  sorts by timestamp. It is a projection, not an authoritative state join.
- Rust implementation lives in `agentrsi-governance::crdt`; properties tested:
  commutativity, associativity, idempotence, monotonicity and well-formedness
  preservation (Coq T9 mapping).

Consequences: no ambiguity between Python and Coq descriptions; old format
chains remain verifiable; new writes use the fixed-point authoritative join.
