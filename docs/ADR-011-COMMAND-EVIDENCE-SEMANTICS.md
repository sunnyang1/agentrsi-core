# ADR-011: Authoritative Command, Receipt and Evidence Semantics

Status: accepted (2026-12-20); revised 2026-12-20 after independent boundary
review (adds §8 tenant namespace, §9 CLI verdict/diff contract, §10 binding
contract version).
Scope: P0-00 contract freeze for the Rust authoritative kernel and the PyO3
binding. Every item below maps directly to an executable test (see the
`AR-*` identifiers in `crates/*/tests/` and `FIDES/tests/`).

## 1. Idempotency boundary

A command is uniquely identified inside a tenant by `command_id`. The stored
request fingerprint commits to:

- tenant (`CommandContext.tenant`);
- stream (`stream_id`);
- actor (`CommandContext.actor`);
- policy revision (`CommandContext.policy_ref`: id, version, content hash,
  ruleset hash);
- command payload (the `TaskCommand` JSON).

`expected_version` and `supplied_timestamp` are *not* part of the fingerprint:
a retry after the stream advanced must still return the original recorded
outcome.

Rules:

1. Same `(tenant, command_id)` + same fingerprint returns the original
   `AppendReceipt` and original events/audit/outbox; nothing is written
   again (events, audit rows, outbox rows, decision evidence).
2. Same `(tenant, command_id)` + different fingerprint returns
   `DuplicateCommandDifferentPayload` (or the recorded rejection if the
   original was a rejection); a receipt is never reused across streams,
   actors, tenants or policy revisions.
3. A command id lives in exactly one tenant namespace. Another tenant using
   the same command id never observes or reuses this tenant's record.
4. Accepted replays return the original `decision_hash` and the original
   committed envelopes (from `event_range`), not `null`/empty.
5. Rejected commands also persist a receipt with the rejection code/detail
   and a non-zero rejection decision hash. A retry returns the *same*
   rejection even if later state changes would make the command legal; a new
   attempt requires a new `command_id`.

## 2. Commit / response boundary

- Failures before the store transaction commits (validation, version
  conflict, fold failure, serialization or canonicalization limit) leave no
  observable state: no events, no head change, no audit, no outbox, no
  command record.
- Once the transaction commits, a lost response is recoverable: retrying the
  same command returns the original accepted receipt, `decision_hash` and
  envelopes. There is no permanently indeterminate outcome.
- SQLite is the production authoritative store (`KernelSession(db_path=...)`
  / `ADLRSI_KERNEL_DB`). One SQLite transaction writes events, stream head,
  command record, decision evidence, audit records and outbox rows.
- The JSONL journal is an export / migration / offline-audit format only; it
  is never written on the authoritative commit path.
- `execute_on_stream` and `KernelSession.commit` share the same runtime
  commit routine and receipt semantics.

## 3. Decision evidence and timestamps

- `compute_decision_hash` and `request_fingerprint` return explicit `Result`s;
  no `unwrap_or_default` / empty-hash fallback exists.
- Canonicalization failures or limit violations reject the command and never
  reach storage. Stored command/audit records always carry a real non-zero
  decision hash and the caller-supplied `recorded_at` timestamp (never a
  fixed catalog timestamp).
- Audit `record_hash` commits to the actual record bytes. Audit sequence is
  per stream (next = max + 1) with a previous-hash chain, so appends do not
  restart at sequence 0.
- Command record ids (`audit_id`, `message_id`) are collision checked: same id
  and identical content is idempotent; same id with different content is an
  explicit conflict, never `INSERT OR IGNORE`.

## 4. Evidence levels, signatures and keyring

`AuditMode` is explicit:

- `full`: every event must be signed in addition to L1/L2/L4/L5/L6 checks.
  Keyring lookup is by `(signer, key_version)`.
  - invalid signature -> `fail`;
  - signature present, key missing -> `missing_evidence`;
  - policy requires signatures (`rules.require_signatures = true` or
    `rules.signature_policy.required = true`) and event unsigned ->
    `missing_evidence`;
  - missing key evidence must influence the final status, never only a
    counter;
  - policy_ref present without matching policy snapshot -> `missing_evidence`
    (mismatch -> `fail`);
  - `pass` only when every level and every required signature verifies.
- `hash_only` (legacy): skips signature verification for historical unsigned
  fixtures and is reported explicitly as `mode = hash_only`; it never claims
  full signature verification. Policy/hash/semantic checks still apply.

Status precedence: `fail` > `missing_evidence` > `pass`.

Checkpoint verification (`audit verify-checkpoint`) signs
`CHECKPOINT_DOMAIN_V2 || checkpoint_id || 0x00 || digest` with Ed25519 keys
from the versioned keyring. No witnesses -> `missing_evidence`; bogus or
tampered signatures/digest/stream head -> `fail`; only verified witness
signatures -> `pass`.

CLI fail-closed rules: empty input, malformed JSONL lines, missing target
stream, missing/invalid snapshot, missing snapshot head, or empty replay
stream all exit non-zero and never print `pass` / `consistent: true`.

## 5. Task state machine and closing table

`TaskCreated` is valid only at stream version 1 (empty stream); a repeated
Create on a non-empty stream is rejected before append and by fold.

Normal transitions remain the Python `_TASK_TRANSITIONS` table. Closing is
outcome-specific and applied identically by `decide`, `TaskState::fold`, the
read-model projection and the independent auditor:

| current status | `accepted` / `completed` | `rejected` | `cancelled` |
|---|---|---|---|
| open | no | no | yes |
| assigned | no | no | yes |
| in_progress | no | no | yes |
| submitted | no | no | yes |
| validated | yes | no | yes |
| rejected | no | yes | yes |
| closed | no | no | no |

Any other outcome string is rejected. Fold failures on a decision's generated
events abort the commit before the store transaction, so no replay-failing
state can be persisted. `decide`, `fold`, `TaskProjection` and the independent
semantic auditor must agree on every vector.

## 6. External decision context snapshot

Rust receives an immutable `DecisionContextSnapshot` (policy revision,
schema version, known capabilities, known parents, active actors, optional
shared-resource state with version/head hash). The binding validates the
snapshot schema version and that `policy_revision == context.policy_ref`; it
never accepts a precomputed "allowed" boolean.

Fail-closed rules when context is absent:

- non-empty required capabilities without a capability registry -> reject;
- a parent task without a lineage registry -> reject;
- a DID actor without an identity registry -> reject;
- a shared-resource claim without resource evidence -> reject.

Resource decisions are bound to the authoritative resource state version in
the store; a stale snapshot version is rejected. Bare `KernelSession` and the
governed registry produce the same verdict for the same snapshot.

## 7. Production single-writer configuration

With `ADLRSI_KERNEL_AUTHORITATIVE=1`:

- `ADLRSI_KERNEL_DB` (or explicit `db_path`) must be provided; memory stores
  and journal-only sessions are refused at startup;
- the binding and the keyring file (`ADLRSI_KERNEL_KEYRING`) must load;
- plain Python registries remain closed (writes raise `GateViolationError`).

## 8. Tenant ownership and namespace (P0.1, added by boundary review)

Tenant isolation is a store-contract property, not a caller-side convention:

- Streams, heads, events, snapshots and per-stream audit sequences are keyed
  by `(tenant, stream_id)` in the `EventStore` trait and in both backends
  (`agentrsi-store` memory maps and `agentrsi-store-sqlite` tables). The trait
  itself takes `tenant` on `read_stream` / `head` / `stream_len`, so a foreign
  tenant cannot append, read, fold, replay or head-query another tenant's
  stream even when it knows the stream id and version.
- `AppendRequest.tenant` must be non-empty (no wildcard empty tenant) and
  every appended event's `content.tenant` must equal `request.tenant`,
  otherwise `InvalidChain`. Requests for a stream id that exists only under
  another tenant see an empty stream (`VersionConflict { expected, actual: 0 }`
  for a non-zero expected version; genesis accepted in its own namespace).
- Audit records are tenant-scoped: key `(tenant, audit_id)` in storage, and
  rejection audit ids generated by governance are deterministic per tenant
  (`audit-{tenant}-{command_id}`). Two tenants reusing the same `command_id`
  each get an independent rejection receipt, a non-zero `decision_hash`, an
  independent audit row and an idempotent replay of their own outcome.
- SQLite migrates legacy v1 databases on open: `PRAGMA user_version` moves
  from 1 to 2, tables are rebuilt with composite tenant keys, and the stream
  tenant is carried over from the old `streams.tenant_id` column. Migration
  preserves events, heads, snapshots, commands, evidence and audit records.
- Acceptance tests: `p0_tenant_isolation` (memory `AR-TEN-01..03`, SQLite
  `AR-TEN-04..05` plus legacy migration `AR-TEN-06`) and FIDES
  `test_cross_tenant_streams_and_rejection_audits_are_isolated`.

## 9. CLI verdict aggregation and diff verification (P0.2)

- `audit verify` evaluates every report first and only then prints. If any
  report is not `pass`, the command exits non-zero and stdout contains no
  `"status":"pass"` line at all (no streaming of "pass" before a later bad
  line is discovered). `verify_jsonl` failures (malformed JSONL, empty input)
  likewise exit non-zero before any report is printed.
- `audit diff` is a real replay consistency check, not a last-hash compare.
  Before comparing the snapshot head it runs `verify_stream` over the grouped
  replay stream: L1 structure (continuous versions, event type/schema sanity,
  duplicate event ids, genesis rules, previous-hash forward chain), L2 event
  hashes, L4 independent semantic fold and projection consistency, L5 policy
  evidence and, in `full` mode, keyring/signature verification. The CLI
  accepts `--policy`, `--keyring` and `--mode full|hash_only` for `diff`.
- On any verification failure or head mismatch: exit code 1, stdout JSON has
  `"consistent": false` and a `first_divergence` object (with
  `error_code: stream_verification_failed` or `head_mismatch` and the
  underlying divergence fields). On success: exit 0, `"consistent": true`.
  `hash_only` remains explicit and never skips L1/L2/L4/L5.
- Acceptance tests: `p0_cli_fail_closed::cli_verify_mixed_input_never_prints_pass`
  and `p0_cli_fail_closed::cli_diff_really_verifies_order_chain_hash_and_semantics`
  (authentic stream passes; swapping the first two events fails even though
  the last event and head hash are unchanged; tampering a middle event hash
  and recomputing successors without a valid chain also fails).

## 10. Binding contract version (P0.3)

The PyO3 module exports `KERNEL_CONTRACT_VERSION`; the Python cutover layer
(`FIDES/adl_lite/kernel_authority.py`) defines
`EXPECTED_KERNEL_CONTRACT_VERSION` and `load_kernel()` refuses to return a
binding whose constant is missing or different. Any ABI/contract-visible
change to the binding (session methods, receipt/verdict JSON shape, tenant
parameters) must bump the constant in `crates/agentrsi-py` and the expected
value in FIDES in the same change, so a stale `.pyd` cannot be paired with a
newer Python layer. Test:
`test_kernel_adversarial.py::test_stale_binding_without_contract_version_is_refused`
plus the normal import path asserting equality.

## 11. P1 closure: signed evidence, snapshot provenance, fault semantics and audit coverage

### 11.1 Event signing and key rotation (P1.1)

- `agentrsi-crypto::EventSigner` pairs an `ActorId` signer with a
  `key_version` and an Ed25519 signing key. `KernelSession` accepts a JSON
  signing key file (`{"signer", "key_version", "private_key_hex"}`) via
  `signing_key_path`; startup rejects a missing file, empty signer,
  `key_version == 0`, a seed that is not 32-byte hex, a key not registered in
  the supplied keyring, or a registered public key that differs from the
  private key.
- `EnvelopeFactory` automatically signs every committed event when a signer
  is configured (`signatures: [EventSignature{signer, key_version,
  signature}]`, domain-separated Ed25519 over the event hash). Every
  `KernelSession` used by production cutover must have `signing_enabled()`.
- Rotation is verified by `(signer, key_version)`: historical events remain
  verifiable with the old registered key while new commits use the current
  key version; no fallback across versions. Missing key material is
  `missing_evidence`, invalid signatures are `fail`, and `full` mode never
  returns `pass` unless every event signature verifies.
- `hash_only` remains an explicit legacy opt-in and cannot be selected by the
  production Python gate: `adl_lite/kernel_authority.py` refuses
  `verify_jsonl(..., {"mode": "hash_only"})` when
  `ADLRSI_KERNEL_AUTHORITATIVE=1`.
- Production configuration now requires `ADLRSI_KERNEL_SIGNING_KEY` in
  addition to the SQLite DB and keyring; `KernelAuthority` checks
  `session.signing_enabled()` at startup. Binding contract version bumped to
  `adr-011-p1-signed-evidence-v3`.

### 11.2 Snapshot provenance and diff authentication

- Snapshots carry provenance over `(stream_id, stream_version, head_hash)`
  in a separate domain: `SNAPSHOT_DOMAIN_V2 || u64_be(len(stream_id)) ||
  stream_id || u64_be(stream_version) || head_hash`. The length prefix
  removes stream-id/version boundary ambiguity; signatures made in the
  checkpoint or event domain do not verify as snapshot provenance.
- `audit diff` in `full` mode requires snapshot metadata (`stream_id`,
  `stream_version`, `head_hash`) and a provenance signature verifiable with
  `--keyring`. Failure codes are explicit and fail closed:
  `snapshot_metadata_missing`, `snapshot_stream_mismatch`,
  `snapshot_version_mismatch`, `snapshot_unsigned`,
  `snapshot_provenance_malformed`, `snapshot_key_missing`,
  `snapshot_signature_invalid`, or `head_mismatch`. Even in `hash_only`
  mode, present metadata must still match the replay (`snapshot_provenance`
  reports `absent_hash_only` / `not_verified_hash_only` and never claims
  verification).
- `audit diff` output now includes `replay_version`, `snapshot_version`,
  `snapshot_authentic`, `snapshot_provenance` and `verification`.
  `consistent` is true only when stream verification, metadata checks,
  provenance checks (in full mode) and head equality all pass.

### 11.3 Store read fault semantics (P1.2)

- `EventStore` read methods (`audit_records`, `outbox`, `command_record`,
  `decision_evidence`) return `Result<_, AppendError>` in both memory and
  SQLite stores. Poisoned locks and SQLite errors surface as
  `StorageUnavailable` / `Other` instead of `Default::default()` or filtering
  out failed rows; missing tables and corrupt row bytes are errors, never an
  empty list or `None`.
- PyO3 read helpers map these failures to `ValueError`; `KernelSession.commit`
  surfaces an idempotency-lookup store failure as a rejected receipt with
  code `StoreError` instead of silently skipping the lookup.
- SQLite tests `p1_fault_semantics` corrupt row blobs and drop each evidence
  table to prove read failures are not masked.

### 11.4 Resource lifecycle audit coverage and unknown schema

- Shared-resource claims now emit `resource.claimed` before `task.claimed`,
  and validation failure or task close emits `resource.released` before
  `task.validated` / `task.closed`; resource state version and `head_hash`
  advance with the stream, and the independent semantic fold verifies them.
- Any event whose `schema_version` is not `V2` is reported as
  `Unsupported` with `first_divergence.error_code =
  unsupported_schema_version` and `evidence_gap = unsupported_schema_version:{v}`
  in both `full` and `hash_only` modes; it never falls through to a generic
  hash mismatch or pass.
- Python mapping `_RUST_TO_PYTHON` maps `resource.claimed` /
  `resource.released` to `EventType.MESSAGE` for projection compatibility.

### 11.5 Acceptance tests and remaining R5 work

- Rust: `p1_signed_evidence` (4), `p1_audit_coverage` (2),
  `p1_fault_semantics` (SQLite, 2), `p1_cli_signed_evidence` (2).
- Python: `test_p1_signed_commits_full_verify_and_keyring_binding`,
  `test_p1_production_gate_requires_signing_and_refuses_hash_only`,
  `test_p1_sqlite_read_faults_raise_in_python`.
- External witness / transparency archive: implemented in ADR-013
  (`agentrsi-transparency` + `agentrsi audit verify-archive`), covering
  append-only checkpoint logs, Merkle inclusion/consistency proofs and
  witness-signed tree heads. Independent witness custody, remote mirroring and
  gossip remain operational controls.
- Still open (blueprint R5 ongoing): PostgreSQL multi-instance deployment and
+  supply-chain signing/SBOM.

## 12. P0.4 tenant audit identity boundary (2026-12-21)

Stream identity is the composite `(tenant, stream_id)` across storage, audit,
CLI selection, snapshots and checkpoints. Event ids may repeat across tenants
(the runtime factory still derives them from the stream id), so every
addressing surface uses the composite identity rather than assuming event ids
are globally unique.

- `AuditReport.tenant` is explicit; `verify_jsonl` groups by
  `(tenant, stream_id)`. `--tenant` restricts verification to one group;
  without it each tenant group is verified and reported independently.
- `audit replay`, `audit diff` and `audit export-proof` require an unambiguous
  stream. If the same stream id appears under multiple tenants and `--tenant`
  is omitted, they exit non-zero without output. `audit explain` fails closed
  on colliding event ids unless `--tenant` (and optionally `--stream`) narrows
  the selection to one event. `export-proof` emits only the selected tenant's
  event hashes and names the tenant explicitly.
- `verify_stream` rejects mixed-tenant input when no tenant selector is given
  (`AuditError::AmbiguousTenant`). Historical event hashes are never rewritten.
- Checkpoints gain V3 (`CheckpointHeadV3 { tenant, stream_id, stream_version,
  head_hash }`) with canonical ordering over all four fields and a new
  `CHECKPOINT_DOMAIN_V3` digest/signature domain. `evolution::checkpoint_digest_v3`
  and `sign_checkpoint_v3` / `verify_checkpoint_signature_v3` are additive; the
  V2 functions and algorithms are untouched and remain the read-only legacy path.
- Snapshot provenance gains `SNAPSHOT_DOMAIN_V3`, which length-prefixes tenant
  and stream id before version and head hash. `audit diff` uses V3 when the
  snapshot declares a tenant (and rejects a declared tenant mismatch with
  `snapshot_tenant_mismatch`); legacy snapshots without tenant remain verifiable
  only when stream selection is unambiguous.
- Legacy V1 archives and V2 checkpoints stay read-only verifiable. A legacy
  checkpoint/archive that names the same stream id more than once cannot
  identify tenant ownership and returns `unsupported` /
  `ambiguous_tenant_identity` instead of being guessed.
- Transparency archives gain schema `agentrsi.transparency-archive.v3` with V3
  stream heads, `TRANSPARENCY_ENTRY_DOMAIN_V3` and
  `TRANSPARENCY_TREE_HEAD_DOMAIN_V3` for entry hashes and tree-head witness
  signatures. A `.v2` schema is accepted only when it actually carries V3
  heads; legacy-shaped v2 documents remain unsupported. The existing `.v1`
  verifier and its V2 domains are unchanged.
- Regression coverage: `verify_jsonl_groups_same_stream_id_by_tenant_and_reports_tenant`
  (audit), `checkpoint_digest_v3_is_order_independent_for_all_permutations` and
  `checkpoint_v3_signatures_are_domain_separated_and_bind_tenant` (evolution),
  `v3_archive_is_tenant_bound_and_order_independent` and
  `legacy_v2_archive_with_ambiguous_tenant_identity_is_unsupported`
  (transparency), `p04_tenant_audit_identity` (CLI), and same-event-id tenant
  probes in memory, SQLite and PostgreSQL store suites.
- Binding contract version bumped to `adr-011-p0.4-tenant-audit-v4` because
  the verify_jsonl report JSON now carries `tenant` (and diff output carries
  the selected tenant).
