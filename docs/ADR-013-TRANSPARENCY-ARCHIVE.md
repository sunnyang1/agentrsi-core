# ADR-013: External transparency archive and append-only proofs

- **Status:** Accepted (implemented in `agentrsi-transparency` + `agentrsi audit verify-archive`)
- **Date:** 2026-12-20
- **Related:** ADR-011 §4 (checkpoints), blueprint §12.4 (tamper boundary) and RG5 / P1.3

## Context

ADR-011 gives every checkpoint a domain-separated digest over sorted
`(stream_id, stream_version, head_hash)` triples plus witness signatures. That
proves a checkpoint was signed, but a local checkpoint file can still be
replaced or dropped by an operator who rewrites history: there is no ordered
record of checkpoints, no way to show a checkpoint is committed into a larger
log, and no way for an auditor holding an old signed tree head to check that
the log only grew.

## Decision

`agentrsi-transparency` maintains an append-only archive of witness-signed
checkpoints and commits it with a Merkle tree that supports compact inclusion
and consistency proofs.

### Document

`evidence/transparency_archive.json`, schema `agentrsi.transparency-archive.v1`:

```json
{
  "schema": "agentrsi.transparency-archive.v1",
  "log_id": "did:key:runbook-transparency-log",
  "entries": [{
    "index": 0,
    "checkpoint_id": "runbook-drill-checkpoint",
    "stream_heads": [["task:runbook-v2", 5, "<head hex>"]],
    "checkpoint_digest": "<canonical checkpoint digest hex>",
    "prev_entry_hash": "<64 zeros for entry 0>",
    "entry_hash": "<hex>",
    "witness_signatures": [{"signer": "...", "key_version": 1, "signature_hex": "..."}]
  }],
  "tree_head": {
    "tree_size": 1,
    "root_hash": "<hex>",
    "witness_signatures": [{"signer": "...", "key_version": 1, "signature_hex": "..."}]
  }
}
```

- `checkpoint_digest` is recomputed from `stream_heads` with
  `evolution::checkpoint_digest` and must match.
- `entry_hash = SHA-256(TRANSPARENCY_ENTRY_DOMAIN_V2 || len(log_id) || log_id ||
  index_be_u64 || prev_entry_hash || len(checkpoint_id) || checkpoint_id ||
  checkpoint_digest)`; length prefixes remove concatenation ambiguity.
- Entry 0 binds `prev_entry_hash = 0x00…00`; every later entry binds the
  previous `entry_hash`.
- `(checkpoint_id, checkpoint_digest)` pairs are unique so inclusion lookup is
  unambiguous.
- `witness_signatures` on an entry are the checkpoint witness signatures
  (`CHECKPOINT_DOMAIN_V2`), verified per `(signer, key_version)` through the
  versioned keyring with no cross-version fallback.
- `tree_head.witness_signatures` sign
  `TRANSPARENCY_TREE_HEAD_DOMAIN_V2 || len(log_id) || log_id || tree_size_be_u64
  || root_hash`. Tree heads, checkpoints and snapshots use distinct domains, so
  a signature from one domain never verifies in another.

### Merkle shape and proofs

Leaves are `H(TRANSPARENCY_LEAF_DOMAIN_V2 || entry_hash)`; internal nodes are
`H(TRANSPARENCY_NODE_DOMAIN_V2 || left || right)`. The tree splits at the
largest power of two strictly smaller than `n` (RFC 6962 §2.1 style), which is
independent of the odd-leaf-duplicating `agentrsi-crypto::MerkleTree` frozen by
the golden vectors.

- `inclusion_proof(entries, index)` returns bottom-up siblings; verification
  re-derives the root recursively from the leaf, index and tree size and
  rejects unused or missing proof elements.
- `consistency_proof(entries, old_size)` proves the first `old_size` entries
  are a prefix of the current log; verification takes only the two signed roots
  and sizes and rejects rollback (`old_size > new_size`), equivocation
  (same size, different root) and forged roots.

### Verification semantics

`agentrsi audit verify-archive --archive <file> [--keyring <file>]
[--min-witnesses <n>] [--checkpoint <file>] [--prior-tree-head <file>]`
prints one JSON report and exits non-zero unless `status == "pass"`.

| Status | Meaning |
|---|---|
| `pass` | Structure, chain, digest, Merkle root, every entry witness signature, tree head witness signatures, optional inclusion and optional consistency all verified. |
| `fail` | Structural or cryptographic violation: index/prev/entry-hash mismatch, checkpoint digest mismatch, duplicate entry, tree head size/root mismatch, invalid signature, missing checkpoint in archive, rollback, equivocation, inconsistent roots. |
| `missing_evidence` | Verification inputs insufficient: no keyring / missing public key, zero witness signatures, fewer distinct verified witnesses than `--min-witnesses`, unsigned or under-quorum prior tree head. |
| `unsupported` | Unknown archive `schema` (never silently treated as current). |

`first_divergence.error_code` names the first failure (`entry_index_mismatch`,
`entry_checkpoint_digest_mismatch`, `entry_prev_hash_mismatch`,
`entry_hash_mismatch`, `duplicate_checkpoint_entry`,
`tree_head_size_mismatch`, `tree_head_root_mismatch`,
`entry_witness_signature_invalid`, `tree_head_signature_invalid`,
`missing_public_key`, `insufficient_entry_witnesses`,
`insufficient_tree_head_witnesses`, `checkpoint_not_in_archive`,
`invalid_checkpoint_digest`, `tree_head_rollback`,
`tree_head_equivocation`, `consistency_invalid`,
`missing_prior_tree_head_witnesses`, `unsupported_archive_schema`, …).

Without `--checkpoint` / `--prior-tree-head` the report covers the archive
itself; with them, `checkpoint_inclusion` carries the verified inclusion proof
and `consistency` carries the verified growth proof plus prior tree head
signature counts. A valid archive is a prerequisite: evidence checks do not run
against a non-pass archive.

+### Tenant-bound V3 archives (P0.4)

Two tenants may reuse the same `stream_id`, so a checkpoint stream head now
carries the complete identity:

```json
{"tenant": "tenant-a", "stream_id": "task:shared",
 "stream_version": 1, "head_hash": "<hex>"}
```

- `agentrsi.transparency-archive.v3` (also accepted as `.v2` only when the
  document actually has V3 heads) stores these objects in each entry's
  `stream_heads`. The `.v1` schema remains read-only verifiable with its
  original V2 domains.
- The checkpoint digest is `evolution::checkpoint_digest_v3`, ordered by
  `(tenant, stream_id, stream_version, head_hash)` and hashed under
  `AgentRSI/checkpoint/v3\0`; duplicate `(tenant, stream_id)` identities are
  rejected. Checkpoint witness signatures use `CHECKPOINT_DOMAIN_V3`.
- Entry hashes use `AgentRSI/transparency-entry/v3\0`; tree-head witness
  signatures use `AgentRSI/transparency-tree-head/v3\0`. Changing only a
  tenant field changes the digest and invalidates the old checkpoint
  signature, entry hash, tree head and inclusion proof.
- Legacy V1/V2 checkpoints or archives that repeat a `stream_id` without
  tenant identity cannot be interpreted without guessing; verification reports
  `unsupported` with `ambiguous_tenant_identity`.

## Residual risks

- The archive file and witness keys in the drill use public, non-secret test
  seeds; production requires independently operated witness keys (ideally HSM
  or remote signers) and periodic mirroring of tree heads outside the
  operator's control. Code can verify quorum and append-only proofs, not key
  independence.
- A single mutable local archive file does not prevent an operator from
  presenting two different archives to different auditors; external
  timestamping / gossip between witnesses is the operational control for that
  (the consistency proof only detects equivocation when an auditor holds a
  prior signed tree head).
- Witness revocation/rotation is expressed by `key_version`; policy for which
  versions count as an acceptable quorum is a deployment decision.

## Evidence

- Crate tests: `crates/agentrsi-transparency` (Merkle round-trips for all sizes
  up to 20–24, archive verification, tamper cases, domain separation,
  inclusion/consistency evidence, rollback/equivocation).
- Conformance: `crates/agentrsi-conformance/tests/p1_transparency_archive.rs`
  (AR-ARCH-01..03).
- CLI: `crates/agentrsi-cli/tests/p1_cli_transparency.rs` (positive evidence
  path plus missing-key/quorum, tamper, rollback, equivocation, unsupported
  schema and malformed input).
- Runbook evidence: `evidence/transparency_archive.json` regenerated by
  `cargo run -p agentrsi-transparency --example build_runbook_archive` and
  cross-checked in CI.
