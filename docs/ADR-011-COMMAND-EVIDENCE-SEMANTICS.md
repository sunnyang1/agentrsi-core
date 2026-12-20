# ADR-011: Authoritative Command, Receipt and Evidence Semantics

Status: accepted (2026-12-20)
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
