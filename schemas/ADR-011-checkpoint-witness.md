# ADR-011: TransparencyCheckpoint and external witness

- Status: Accepted
- Decision: A checkpoint binds, for every stream, `(stream_id, stream_version,
  head_hash)` sorted by stream id, plus a Merkle root and externally supplied
  witness signatures. Checkpoint bytes are domain-separated with
  `AgentRSI/checkpoint/v2\0`.
- Local hash chains alone are not non-repudiable. Checkpoints must be stored
  outside the writer's control to provide tamper visibility. Missing witness
  evidence is reported as `missing_evidence`, never as pass.

Consequences: independent verification can detect whole-chain rewrite; the
kernel still performs no IO or clock access.
