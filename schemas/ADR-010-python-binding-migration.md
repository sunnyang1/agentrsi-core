# ADR-010: Python binding migration role

- Status: Accepted
- Decision: `agentrsi-py` exposes `decide_json`, `fold_json` and `verify_jsonl`
  as a migration interface. It is used to run existing pytest and Python/Rust
  differential tests, not as a permanent high-performance hot path.
- After cutover Python clients call the Rust kernel; they never append
  authoritative domain events themselves. The Python implementation is kept
  as a frozen differential oracle only.

Consequences: migration is testable without rewriting FastAPI/RealFix; the
binding must not accumulate new governance logic.
