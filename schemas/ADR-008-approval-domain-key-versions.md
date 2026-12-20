# ADR-008: Approval domain, key versions and historical revocation

- Status: Accepted
- Decision: Approval signatures cover `APPROVAL_DOMAIN_V2 || canonical(approval)`,
  where the domain binds engine_id, candidate_hash, scorecard_hash,
  bench_commitment, policy_ref, lineage_id, generation, incumbent_event_hash,
  decision_hash and schema_version.
- Keys are versioned. Verification uses the key version referenced by the
  historical record; revoking a key affects future commands only and never
  erases historical signatures.
- Acceptor and reviewer must differ; multi-signer approvals deduplicate DIDs;
  signature verification precedes held-out reveal.

Consequences: approval substitution and replay attacks are detectable; no
private key is ever stored in the event store.
