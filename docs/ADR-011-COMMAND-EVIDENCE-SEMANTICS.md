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
