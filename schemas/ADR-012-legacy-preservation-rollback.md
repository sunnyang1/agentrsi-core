# ADR-012: Legacy event preservation, mirroring and rollback

- Status: Accepted
- Decision: v1 events are stored verbatim and verified by `CanonicalV1Legacy`.
  They are never rewritten in place. A v2 mirror must retain `legacy_event_hash`
  and a conversion report; the original chain remains the primary evidence.
- Before any v2 write, rollback may return to the Python writer. After v2
  writes exist, rollback must be Rust-to-Rust or via a Python v2 read-only
  compatible layer. Cutover is per bounded context.

Consequences: rollback is bounded and explicit; no silent format migration.
