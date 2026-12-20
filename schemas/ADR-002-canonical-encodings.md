# ADR-002: CanonicalV1Legacy and CanonicalV2

- V1 legacy reproduces `json.dumps(obj, sort_keys=True, default=str)` with
  Python's separators `(', ', ': ')`, `ensure_ascii=True`, and floats rounded
  to 6 decimals with round-half-to-even. Used only for read-only verification
  of historical events.
- V2 is strict: compact JSON, sorted object keys, integers only, lowercase
  hex, explicit nulls, no Unicode normalization, domain-separated hashes.
- Event hash: `SHA256("AgentRSI/event/v2\0" || canonical(content))`.
- Signature: `Ed25519_sign("AgentRSI/event-signature/v2\0" || event_hash)`.
- Unknown schema versions are `UnsupportedSchema`, never silently skipped.

Consequences: historical hashes stay verifiable; new writes are deterministic
across platforms and languages.
