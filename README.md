# agentrsi-core

The Rust kernel for [AgentRSI / FIDES](https://github.com/sunnyang1/agentRSI) validates commands, records events and rebuilds state from history. The Python framework runs model calls, code repair experiments and independent behavior checks. The [PyO3 binding](crates/agentrsi-py/src/lib.rs) connects them.

[Quick start](#quick-start) · [Architecture](#architecture-as-landed) · [Migration drill](evidence/MIGRATION_DRILL.md) · [Operations](docs/RUNBOOKS.md) · [CI](https://github.com/sunnyang1/agentrsi-core/actions/workflows/ci.yml)

## Current kernel status · 2026-12-25

| Interface | Current version |
|---|---|
| Kernel | `0.1.0` · Rust 2021 · minimum Rust 1.89 · MIT |
| Python binding | `adr-011-p2.0-migration-v8` · `abi3-py39` · [Python adapter](https://github.com/sunnyang1/agentRSI/blob/main/adl_lite/kernel_authority.py) |
| Persistence | SQLite and PostgreSQL schema version 3 |

**P2.0 migration is complete.** The [migration drill](evidence/MIGRATION_DRILL.md) covers a quiescent SQLite source, a PostgreSQL destination, digest verification, retry and rollback. P2.1 pre-production validation remains open. Consult the [runbooks](docs/RUNBOOKS.md) and [threat model](docs/THREAT_MODEL.md) before planning a deployment.

The latest refactor separates [stream replay and version checks](crates/agentrsi-engine/src/stream_replay.rs) from command handling and isolates [task transition rules](crates/agentrsi-projections/src/task_transitions.rs) in the projection layer. CI also rejects `dbg!`, `todo!` and `unimplemented!` in the checked targets. The binding contract is unchanged.

**Where to look for results.** Kernel tests cover state transitions, persistence, replay and audit. [FIDES](https://github.com/sunnyang1/agentRSI) reports whether a proposed software change passed its independent behavior checks and how much work it took. The milestone history below retains the versions in use at each stage.

## The Idea: Origin, Reasoning, Evolution, Landing

This section is the story of the project — where the idea came from, how it was reasoned through from first principles, how the design changed once it met the Python oracle, and what actually landed.

### 1. The Beginning — why this kernel exists at all

The idea did not start as "let us rewrite the project in Rust". It started with a reframing of what AgentRSI **is**.

The existing Python codebase (`FIDES/adl_lite`) had already accumulated the raw material of a serious governance engine:

- `Event` / `EventChain`: immutable events chained by SHA-256 hashes, with derived state;
- `TaskRegistry` / `GovernedTaskRegistry`: task lifecycle with a governance wrapper;
- `GateKeeper`: seven deterministic gates evaluated in a fixed order;
- `AnchorSpec` / `AnchorChain`: versioned governance contracts and anchor history;
- `EvolutionEngine` / `ArtifactEvolutionEngine`: charter checks, scenario replay, strict dominance, budgets, rollback, commit–reveal, scorecards and lineage;
- `SignedApproval`: Ed25519 approvals binding candidate, scorecard, benchmark and engine;
- `ExecutionLog`: execution receipts, Merkle roots and governance-chain anchoring;
- `CRDTState`: mergeable status, confidence and counters;
- Coq / Iris / TLA⁺ models and a pytest suite.

So AgentRSI already had the *shape* of an event-sourced kernel. What it did not have was a single, explicit, durable, independently verifiable **authority**.

The breakpoint was the gap between "event-driven" and "event-sourced":

| Symptom in the Python-only system | Why it blocked a long-term authoritative core |
|---|---|
| `payload: dict[str, Any]` | No typed contract per event or schema version |
| Model internals generating UUIDs and reading the clock | Non-deterministic decisions; replay depends on the host |
| Hashing through `json.dumps(default=str)` with floats | Canonical bytes were implicit and fragile |
| Resource locks held in in-process dictionaries | Ownership was not reconstructible from events |
| Governance audit written as generic `MESSAGE` entries | Decisions were not typed evidence |
| Rejected operations never entered the chain | Failures were unexplainable after the fact |
| Recursive cancellation mutating several chains directly | Cross-stream operations had no explicit boundary |
| Python and Coq CRDT ordering not fully aligned | One of them had to become the single authority |
| Hash chain providing only local tamper visibility | Not the same as non-repudiation |

On **2026-12-19**, the write-up `AgentRSI_Rust_Kernel_Rewrite_Blueprint.md` (v0.1) recorded the decision:

1. AgentRSI should be defined as an **event-sourced, replayable, auditable agent governance and evolution engine** — not as a collection of Python agent scripts.
2. Rewrite the **authoritative kernel** in Rust: event model, command decisions, state folding, governance gates, evolution acceptance, CRDT, hashing/signing, persistence interface, replay and independent audit.
3. Do **not** rewrite the whole repository. Python keeps LLM calls, experiments, RealFix / SWE-bench, sandboxes, semantic web and scientific computing.
4. Do **not** translate line by line. Treat existing Python, Coq, TLA⁺ and tests as the *semantic input* and rebuild explicit contracts and module boundaries.
5. Do **not** do a big-bang switch. Build read-only verification and differential tests first, then shadow decisions, then cut over the authoritative write path.
6. In the end there is **exactly one authoritative kernel**. Python is a client and experiment environment, never a permanently parallel second core.

The first sentence of the new definition was the real turning point:

> Persistent events are the source of truth for state; database current state, caches, dashboards and search indexes are only rebuildable projections. If a projection disagrees with the event stream, the event stream wins.

### 2. The Thinking — first principles behind the design

The design was derived from a small set of non-negotiable questions:

*If all we have is an event stream, the Rust store and public inputs, can we independently reproduce: (a) whether a command was allowed, (b) exactly what was written, and (c) when two histories are equivalent?*

Everything else follows from answering those three questions deterministically.

#### 2.1 Three pure functions and strict boundaries

```text
decide(command, state, context, policy)
    -> Accepted(events, audit, outbox)
    -> Rejected(reason, optional audit)

fold(state, event)
    -> new_state | ApplyError

verify(stream, policy_registry, key_registry)
    -> AuditReport
```

- `decide` and `fold` are synchronous pure functions. They never append events, never verify signatures, never read a clock, never generate IDs, never perform IO and never use `unsafe` (`#![forbid(unsafe_code)]` on every crate).
- All time, IDs, actors, policy references and expected versions enter through `CommandContext` supplied by the runtime.
- Persistence, idempotency, optimistic concurrency, Outbox and Saga belong to the runtime layer.
- `verify` never needs a running agent or an LLM.

#### 2.2 Consistency and stream model

- A single `append` modifies exactly one domain stream and atomically commits events, typed audit records and Outbox intents.
- Streams are explicitly named: `cap:<id>`, `task:<id>`, `agent:<id>`, `policy:<id>`, `resource:<id>`, `evolution:<engine>:<lineage>`, `execlog:<capability>`, `audit:<engine>`.
- `expected_version` implements optimistic concurrency: competing appends at the same version — exactly one wins, the rest receive `VersionConflict`.
- A repeated `command_id` with the same request hash is an idempotent retry returning the original receipt; the same `command_id` with a different payload is `DuplicateCommandDifferentPayload`.
- Cross-stream work (e.g. cascading cancellation) is an explicit deterministic Saga / Process Manager with shared `correlation_id` and `causation_id`; there is no global lock and no implicit cross-stream mutation.
- Resource ownership is derived from `resource:<id>` streams; in-memory locks are only a cache and must be recoverable from events.

#### 2.3 Encoding, arithmetic and ordering

- **CanonicalV1Legacy** reproduces the bytes hashed by the Python `Event._compute_hash()` exactly (`json.dumps(obj, sort_keys=True, default=str)`, Python separators, `ensure_ascii=True`, floats rounded to 6 decimals with round-half-to-even). It exists *only* to verify historical events read-only. They are never rewritten in place.
- **CanonicalV2** is strict: compact JSON, sorted object keys, integers only, lowercase hex, explicit nulls, no implicit Unicode normalization, bounded input size/depth/items/key length.
- Hashes are domain-separated:
  - event hash = `SHA256("AgentRSI/event/v2\0" || canonical(content))`
  - signature = `Ed25519_sign("AgentRSI/event-signature/v2\0" || event_hash)`
  - approval domain = `AgentRSI/approval/v2\0`; checkpoint domain = `AgentRSI/checkpoint/v2\0`
- Confidence and trust are `u32` fixed-point in `0..=1_000_000`; Python floats are clamped, multiplied by `1e6`, rounded half-to-even and clamped again. No float appears in a governance decision. Example: `0.1234565 -> 123456`.
- `stream_version` is the only authoritative ordering key; `recorded_at` is externally supplied metadata. There is no cross-stream global clock; checkpoints sort by stream ID, so their digest is order-independent.

#### 2.4 Rejections are evidence, not silence

- A rejected `decide` produces **zero domain events**, so the task chain only records accepted facts.
- A rejection may emit a typed `GovernanceDecisionRecorded` / `RejectedAttempt` audit record on `audit:<engine>`, containing command hash, stream, expected version, policy ref, gate, rejection code and decision hash.
- Failures are therefore explainable by joining two streams rather than polluting the task history.

#### 2.5 No silent pass

Unknown schema versions are `UnsupportedSchema`, missing policy or missing witness evidence is `missing_evidence`, signature/key problems never become a pass, and the CLI exits non-zero on anything other than `pass`. There is no silent fallback in the Python binding either: if the binding is missing or the kernel rejects, the write fails.

#### 2.6 Single writer and migration boundary

- The Rust kernel is the only implementation allowed to accept, decide and commit authoritative task events.
- The PyO3 binding is explicitly a **migration interface** (ADR-010), used to run existing pytest and differential tests. It must not accumulate new governance logic.
- The Python implementation is frozen as a differential oracle.

#### 2.7 What was deliberately left out (non-goals)

- No attempt to raise RealFix / SWE-bench solve rate as an acceptance metric for the rewrite.
- No translation of the entire Python repository.
- No distributed consensus or blockchain in the first phase.
- No exactly-once claim for messaging (Outbox is at-least-once, consumers deduplicate by `message_id`).
- No claim that cryptographic hashes equal business truth.
- The Rust kernel never calls an LLM, database, system clock or network directly.

### 3. The Transformation — what changed when the idea met the oracle

The blueprint defined six phases with exit gates RG0–RG5. The idea survived, but several parts of it were corrected by differential evidence from the Python oracle.

```text
R0 Freeze specification and export baseline
R1 Types, canonical codecs, crypto, read-only audit
R2 Pure task/governance kernel and Python differential binding
R3 Persistence, runtime, shadow decisions, Python cutover
R4 Evolution, commit-reveal, execution attestation, checkpoints, independent semantic validation
R5 Productionisation: threat model, runbooks, failover drill, SQLite, quotas, service facade
```

**R0 — Freeze the meaning.** Wrote ADR-001 … ADR-012 and exported a golden corpus straight from the Python implementation: 116 events across 8 scenarios (`normal`, `orphan`, `rework`, `resource_contention`, `rollback`, `multisig`, `capability`, `exec`) plus 5 GateKeeper decision vectors. The specification is now executable, not prose.

**R1 — Make the bytes comparable.** Implemented the newtypes, both canonical codecs and SHA-256 / Ed25519 / Merkle. A subtle trap was found here: the golden generator had to reproduce Python's `_round_floats(6)` behavior or hashes would never match. The legacy event hash `8342c6a7…6a1a`, the chain hashes and the Merkle root `e31dd30a…fade` are reproduced byte for byte.

**R2 — Prove the semantics.** Implemented `decide` / `fold` / `replay`, the task status machine, the seven gates in fixed order, rework-loop counting, resource streams, versioned anchors, CRDT presence merge, strict dominance and scorecards. The Python differential test immediately found a real bug: the Rust structure gate derived event keys from the dotted last segment (`task.submitted` → `submitted`) while the Python anchor key is `task_submit`. That was fixed with an explicit mapping. This is the first proof of the method: the oracle, not the specification text, decides whether equivalence holds.

**R3 — Close the loop on exactly one writer.** This is where the original idea changed the most.

- *First attempt:* "cutover" meant the Python registry submits a command and Rust appends the event, but Python still constructed and appended some authoritative events itself. That violated ADR-001's single-writer rule.
- *Correction:* introduced the PyO3 `KernelSession` as the **single authoritative write entry**: it folds `TaskState` from its own Rust store, runs `decide`, builds canonical V2 envelopes, appends atomically with OCC + idempotency, returns receipts and persists decision evidence. `FIDES/adl_lite/kernel_authority.py` only submits commands and projects the envelopes returned by Rust; governed writes no longer emit a Python gate-audit side path. A later P0 pass (ADR-011) made SQLite the authoritative persistent store with single-transaction commits, injected `DecisionContextSnapshot` evidence into the kernel gates, and demoted the JSONL journal to export / offline-audit only.
- *Related corrections forced by the same round:*
  - `verify_jsonl` originally verified line by line, so from the second event of a stream it falsely reported `VersionGap`. It now groups by `stream_id`, verifies the whole stream, takes `from/to` from the group and checks `policy_ref` against an optional policy snapshot (`missing_evidence` when absent, `policy_ref_mismatch` when different).
  - `fold_json` only updated version/head for a full `TaskState`; it now runs the real `Aggregate::fold` for complete states while keeping legacy head-linking for partial state objects.
  - The Rust circuit breaker passed `prior_events: []` and tested `loops >= threshold`; it now carries `holder` and `prior_rework_loops` in `HandoffContext` and uses `prior + 1 >= threshold`, matching the Python oracle.
  - The identity gate gained Python-governed prechecks (`RejectionCode::IdentityMismatch` for non-holder submits and for `validator == submitter`).
  - Lifecycle differential testing was added: 7 scenarios, 37 steps (happy path, rework accept, circuit-breaker threshold, illegal transition, missing fields, non-holder submit, validator is submitter). Result: zero divergence.
  - SQLite persistence was moved into its own workspace because `rusqlite/bundled` needs a C compiler; it implements the full atomic append transaction, OCC, idempotency, snapshots and Outbox rows.

**R4 — Extend proof to evolution and execution.** Commit–reveal binding, extended approval domains with key versions and separation of duties, EXECUTE / ATTEST / CHALLENGE receipts and phase validation, transparency checkpoints binding `(stream_id, stream_version, head_hash)` sorted by stream ID with a domain-separated digest and witness signatures, and an independent semantic folder (`agentrsi-audit::semantic`) that does not reuse writer state types.

**R5 — Make it operable.** STRIDE threat model, executable runbooks for audit / upgrade / rollback, a failover drill document backing every claim with actual command output, quota and tenant checks, a `KernelService` facade, and a multi-platform CI workflow (ubuntu + windows) that regenerates evidence and compares the canonical digest.

**2026-12-20 — adversarial review.** The project's own rule is that documentation is not evidence. A first-principles review asked whether the six RG3/RG5 requirements survive inspection. It produced the defect table above; all items were fixed and re-verified by executing the gates. The review also listed what it *could not* prove (see *Residual risks and open work*).

Summary of how the idea transformed:

| Early idea | What reality forced | Landed form |
|---|---|---|
| Shadow test is enough to prove equivalence | Differentials found real semantic bugs | Golden corpus + 5 decisions + 7 lifecycle scenarios as CI gates |
| Cutover = Rust appends events | Python still constructed authoritative events | `KernelSession` as the single authoritative writer; Python projects receipts only |
| Verify per JSONL line | Multi-event streams falsely reported version gaps | Group by `stream_id`, whole-stream verification, policy snapshot check |
| Fold only links heads | Full `TaskState` was not semantically folded | Real `Aggregate::fold` for complete state, legacy behavior for partial maps |
| Governance logic can live on both sides | Risk of two drifting cores | Rust decides; Python is frozen oracle; binding is migration-only |
| Local hash chain is auditability | Not non-repudiation; JSONL/log can be rewritten by the writer | Transparency checkpoint + external witness interface; residual work flagged |

### 4. The Landing — what actually shipped

The idea landed as a standalone Rust workspace in this repository, pushed as `sunnyang1/agentrsi-core`, with the Python oracle living in the sibling repository `sunnyang1/agentRSI` (`FIDES/`).

#### 4.1 Status by blueprint phase

| Phase | Status | Evidence |
|---|---|---|
| R0 Specification freeze and baseline export | Done | ADR-001…012; `schemas/FORMAL-MAPPING.md`; `golden/corpus.jsonl` (116 events / 8 scenarios, exported from the Python oracle) |
| R1 Types / codec / read-only audit | Done | `CanonicalV1Legacy` + `CanonicalV2`, input limits, SHA-256 / Ed25519 / Merkle, `verify_jsonl`, full CLI |
| R2 Pure governance kernel | Done | State machine, seven gates, rework counting, resource streams, anchors, Scorecard dominance, CRDT, independent semantic verifier, PyO3 binding |
| R3 Persistence / runtime / Python cutover | Done | In-memory + SQLite stores, snapshots, Saga, Outbox idempotency, quotas, `KernelService`; authoritative writes cut over to Rust (`KernelSession`), fail-closed, zero shadow divergence (5 decisions, 116 events, 7 lifecycle scenarios / 37 steps); per-command receipt/idempotent replay, real decision evidence (`decision_hash`, `recorded_at`), single-transaction SQLite commits; JSONL journal is export-only |
| R4 Evolution and execution proof | Done | Commit–reveal, approval domain v2, EXECUTE / ATTEST / CHALLENGE, transparency checkpoint digest with real witness signature verification (versioned keyring, key_version pinned, fail/missing_evidence closed) |
| R5 Extension and productionisation | Done (core) / production rollout ongoing | Threat model review, audit/upgrade/rollback runbooks, failover drill, multi-tenant quota and service facade, governance snapshot injection (`DecisionContextSnapshot`), production configuration gate (`ADLRSI_KERNEL_AUTHORITATIVE=1` requires SQLite DB + keyring + signing key), SQLite crate builds and passes 19 tests (tenant-scoped `(tenant_id, stream_id)` keys, tenant-scoped audit namespace, v1→v2 migration, read fault semantics). External transparency archive (`agentrsi-transparency`, `audit verify-archive`): append-only witness-signed checkpoint log with Merkle inclusion and consistency proofs. PostgreSQL multi-instance store (`agentrsi-store-postgres`, separate workspace, 15 tests): explicit versioned schema, `agentrsi_app` role + RLS on six tenant tables, transactional advisory locks for multi-instance appends, fault semantics. Supply-chain gates (ADR-015): deterministic CycloneDX 1.5 SBOM (`evidence/sbom.cdx.json`, 160 components with SHA-256), `deny.toml` + cargo-deny licenses/bans/sources/advisories, three advisory groups remediated by dependency upgrades, signed release manifest (`AgentRSI/release-manifest/v1` domain) with fail-closed verifier and deterministic drill evidence, tag-triggered release workflow with GitHub OIDC build provenance. Production operations (key custody, PG deployment, first tagged release) remain open |

#### 4.2 What was verified in this repository

Re-run on 2026-12-21:

| Gate | Result |
|---|---|
| `cargo test --workspace --all-targets` | **126 passed, 0 failed** (includes P0 conformance 24 + CLI 7, P1 conformance 6 + CLI 2, P1.3 transparency crate 12 + conformance 3 + CLI 3, release-manifest `ar_sc_01_*` 3) |
| `cargo test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml` | **19 passed, 0 failed** (3 baseline + 4 store-contract + 7 atomicity/failure-injection + 3 tenant-isolation / legacy migration + 2 read-fault semantics; `rusqlite 0.41.1` / SQLite 3.54.1) |
| `cargo test --manifest-path crates/agentrsi-store-postgres/Cargo.toml` (PostgreSQL 16.2, `AGENTRSI_POSTGRES_TEST_URL`) | **15 passed, 0 failed** (`pg_store_contract` 4 + `pg_atomicity` 4 + `pg_rls` 4 + `pg_faults` 3) |
| `cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` (workspace + standalone SQLite + standalone PostgreSQL manifests) | Clean for all three |
| `python golden/generate_sbom.py --check` / `python golden/check_licenses.py` | SBOM 160 components (17 local + 143 registry) over 282 lock entries, byte-identical; 180 packages satisfy the `deny.toml` license allow list |
| `cargo deny --manifest-path <m> check licenses bans sources advisories` (three manifests, cargo-deny 0.22.3) | `advisories ok, bans ok, licenses ok, sources ok` on all three; only ignore is `RUSTSEC-2026-0620` with documented stable-toolchain rationale |
| `python golden/supply_chain_drill.py` | Valid manifest `pass`; tampered manifest `fail` (`sha256 mismatch`); unregistered key `missing_evidence`; flipped signature `fail`; regenerated evidence byte-identical |
| FIDES pytest through the PyO3 binding (8 files, `pyo3 0.29.3`) | **98 passed, 7 skipped** (81 baseline + 12 prior adversarial + cross-tenant + stale-binding + 3 P1 signing/production/fault cases) |
| `golden/shadow_report.py` | `decision_divergences: 0`, `hash_divergences: 0`, `lifecycle_divergences: 0` over 5 decisions + 116 events + 7 lifecycle scenarios / 37 steps |
| `golden/canonical_digest.py` | `9608943e…b6c2`, identical to `golden/cross_platform_digest.txt` |
| `agentrsi audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json --keyring evidence/kernel_keyring.json` | `status: pass`, `mode: full`, `verified_range: [1,5]`, `signature_summary.verified: 5` (all events signed by `did:key:runbook-writer@1`), `head_hash: 9fcf4fb8…e6d3`; without keyring exits 1 `missing_evidence` |
| `agentrsi audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json --policy evidence/kernel_policy.json --keyring evidence/kernel_keyring.json` | `consistent: true`, `snapshot_authentic: true`, `snapshot_provenance: verified`, exit 0; missing keyring/unsigned/wrong stream/version/forged head all exit 1 with explicit first divergence; `--mode hash_only` still checks metadata and reports `not_verified_hash_only` |
| `agentrsi audit verify-checkpoint --checkpoint evidence/checkpoint.json --keyring evidence/checkpoint_keyring.json` | `status: pass`, `verified: 1`, `missing_key: 0`; no keyring exits 1 `missing_evidence` |
| `agentrsi audit verify-archive --archive evidence/transparency_archive.json --keyring evidence/checkpoint_keyring.json --checkpoint evidence/checkpoint.json` | `status: pass`, `entries_verified: 1`, tree head witness verified, `checkpoint_inclusion.verified: true`; no keyring or `--min-witnesses 2` exits 1 `missing_evidence`; tampered root/forged signature/rollback/equivocation exit 1 `fail`; unknown schema `unsupported` |
| `agentrsi audit verify` on valid lines followed by malformed JSONL | exit 1; stdout contains **no** `"status":"pass"` line (verdict computed across all reports before printing) |
| `agentrsi audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json --policy evidence/kernel_policy.json --mode hash_only` | authentic stream `consistent: true`, exit 0; swapped first two events → L1 `stream_verification_failed` with `first_divergence`, `consistent: false`, exit 1; tampered middle hash with unchanged last event also fails |

#### 4.3 Golden anchors

| Artifact | Value |
|---|---|
| Legacy event hash | `8342c6a79a50bacaa8444866b9b1f56b684363735dbe69f8daa53ce8f6d26a1a` (byte-identical to Python) |
| Merkle root | `e31dd30a…fade` — odd leaves duplicated exactly as in Python |
| Cross-platform canonical digest | `9608943e7eddb25292829af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2` (UTC / Asia-Shanghai / America-Toronto, different locales, same digest) |
| KernelSession stream | `task:runbook-v2`, 5 signed events (`did:key:runbook-writer@1`), head `9fcf4fb867fe258f5660edc8208d78707a5d550e4cf93dbfe106d4fc8198e6d3`; snapshot provenance signed by `did:key:runbook-snapshot@1` (`evidence/kernel_keyring.json`) |
| Policy | `adl-task-governance` v1, content hash `706598635b13021529a93f4aa8515fa32c49ebdb5666e5f276141d15bdd7c07d` |
| Checkpoint | `runbook-drill-checkpoint` (`evidence/checkpoint.json`), digest `1d2f9e67c9943a0417f28db0fa5608d6c7fbcbb2dd6c540727da726d08a3a951`, witness `did:key:runbook-witness` v1 (keyring in `evidence/checkpoint_keyring.json`) |
| Transparency archive | `evidence/transparency_archive.json`, log `did:key:runbook-transparency-log`, tree size 1, root `5ad84d3a76a81c58267befd9e302c425844f49ef95aef9e084f0e58146f8cf9e`, entry hash `6e4a3a2c1c2e8f76d85033d789e3f2277053b40e6b8a393199f924b4d4762558`, witness `did:key:runbook-witness` v1 |

#### 4.4 Residual risks and open work (honest record)

These are deliberately not hidden or "wished away":

1. **Bare `KernelSession` calls are gated by injected `DecisionContextSnapshot` evidence, not by hidden booleans.** Gates that need external facts (known capabilities, known parents, active DID actors, shared-resource state, policy revision) read them only from the snapshot; when the snapshot is missing or stale the kernel rejects with `InvalidContext` / `UnknownCapability` / `ParentNotFound` / `IdentityNotActive` / `ResourceConflict` / `StaleDecisionContext` instead of degrading to pass. `FIDES/adl_lite/kernel_authority.py` builds that snapshot from the attached registry and store on every commit (`_registry_snapshot`), and explicit `context_snapshot` is accepted for differential tests. Snapshot `schema_version` and `policy_revision` are validated.
2. **Production configuration is fail-closed.** With `ADLRSI_KERNEL_AUTHORITATIVE=1`, sessions must be given `ADLRSI_KERNEL_DB` (or `db_path`), `ADLRSI_KERNEL_KEYRING` (or `keyring_path`), `ADLRSI_KERNEL_SIGNING_KEY` (or `signing_key_path`) and the binding; missing any of them, an unregistered/mismatched signing key, or a journal-only configuration raises at startup, and plain Python `TaskRegistry` / `GovernedTaskRegistry` refuse to write (`single_writer`). Without the switch plain Python registries remain open for development and differential runs — production must set it.
3. **Audit enforces event signatures and snapshot provenance; missing evidence is reported, never passed.** `KernelSession` commits events signed by the configured `EventSigner` (`signer`, `key_version`), and `verify_jsonl` / `verify_jsonl_binding` / `audit verify` / `audit diff` / `verify-checkpoint` load a versioned keyring (signer + key_version), verify Ed25519 signatures, never fall back across key versions, and only report `pass` when every required signature verifies. `audit diff` in full mode requires snapshot `stream_id`/`stream_version`/`head_hash` plus provenance signed in the independent snapshot domain (`SNAPSHOT_DOMAIN_V2` with length-prefixed stream id). Production Python verification refuses `hash_only`. Residual: key distribution/rotation automation, HSM custody, independently operated witnesses and remote mirroring of the transparency archive remain operational work; the append-only archive with inclusion/consistency proofs is implemented (ADR-013, §4.7).
4. **PostgreSQL multi-instance store and supply-chain gates are implemented but production rollout is open.** `agentrsi-store-postgres` (separate workspace, ADR-014) provides explicit versioned schema install (`install_schema`), fail-closed schema validation on connect, row-level security on six tenant tables via the `agentrsi_app` role, transactional advisory locks serializing multi-instance appends and SQLite-parity fault semantics; 15 tests pass against PostgreSQL 16.2. Supply-chain gates (ADR-015) provide a deterministic CycloneDX SBOM, `deny.toml` + cargo-deny checks, three advisory groups fixed by dependency upgrades, and signed release manifests with a fail-closed verifier and deterministic drill evidence. Residual and not claimed closed: production PostgreSQL configuration (app-role credentials, no superuser/owner connections, single-primary failover drills, TLS termination, SQLite→PostgreSQL replay migration), release-key HSM custody/rotation, first execution of the tag-triggered release workflow, PyO3 wheel inclusion in the SBOM/release manifest, and `RUSTSEC-2026-0620` until upstream ships a fixed `curve25519-dalek`.
5. **GitHub Actions is observed on every push.** Run `50605651779` (commit `0e63c33`) passed all three jobs — `test (ubuntu-latest)`, `test (windows-latest)`, `corpus-reproducibility`; the prior round's run `50576735436` (`17a1bec`) also passed all three. P1 run `50609619473` on `1e11941` passed all three on attempt 2 (attempt 1 raced the FIDES checkout before the P1 FIDES commit was pushed; recorded in §4.6). Cross-OS claims are backed by these runs and the committed digest baseline.
6. **Cross-stream replay protection** (replaying old events into a new stream) is covered by `expected_version` + OCC + command idempotency (receipt lookup precedes version checks; a rejected command retried still returns the original rejection and decision hash without side effects); higher-level correlation validation belongs to the caller.
7. **Independent boundary acceptance vs. existing tests.** The 26 P0 tests of the first round passed, yet an independent adversarial probe still reproduced four contract gaps that those tests did not cover. All four are now fixed at the storage / CLI / binding boundary and frozen as regression probes (see §4.5); "original suite green" and "independent boundary acceptance green" are tracked separately from here on.
8. **Store read faults and unknown schemas never degrade silently.** Poisoned locks, corrupt row bytes, missing tables and SQL errors surface as typed errors in Rust (`StorageUnavailable` / `Other`) and `ValueError` / rejected `StoreError` in Python rather than empty lists or `None`; any non-V2 event schema is reported `unsupported` (`unsupported_schema_version`).

#### 4.5 P0 closure after independent boundary review (2026-12-20)

Four independent probes failed against the first P0 round and are now closed with executable regression tests on both backends:

1. **Tenant ownership and namespace (P0.1).** Stream keys, heads and reads are tenant-scoped inside the store contract itself — `(tenant_id, stream_id)` in both `agentrsi-store` (memory) and `agentrsi-store-sqlite` (schema plus `PRAGMA user_version` 2 migration from v1 rows) — not checked only in Python or at commit call sites. `AppendRequest.tenant` must be non-empty and every event's `content.tenant` must equal it; a foreign tenant cannot append, read, fold or replay another tenant's stream. Rejection audit ids are tenant-namespaced (`audit-{tenant}-{command_id}`), so two tenants may reuse the same `command_id` and both retain independent receipts, audit records and idempotent replays. Acceptance probes: `p0_tenant_isolation` (memory 3 + SQLite 3, including legacy v1 → v2 migration) and FIDES `test_cross_tenant_streams_and_rejection_audits_are_isolated`.
2. **CLI aggregated verdict and real `audit diff` (P0.2).** `audit verify` computes all report verdicts before printing anything: any non-pass report means non-zero exit and stdout never contains `"status":"pass"`. `audit diff` runs full `verify_stream` (L1 version/order/duplicate/forward-chain, L2 hashes, L4 independent semantic fold, L5 policy, keyring/signature check in `full` mode) before comparing the snapshot head, and fails with `consistent:false` plus a `first_divergence` object (exit 1) on any stream violation, not only on a head mismatch. `--mode hash_only` remains an explicit legacy opt-in. Probes: `p0_cli_fail_closed` (`cli_verify_mixed_input_never_prints_pass`, `cli_diff_really_verifies_order_chain_hash_and_semantics`).
3. **Binding contract version (P0.3).** `agentrsi_py` exports `KERNEL_CONTRACT_VERSION`; `FIDES/adl_lite/kernel_authority.load_kernel()` refuses an import whose contract version is absent or mismatched, so a stale `.pyd` cannot be used with a newer Python layer. Probe: `test_stale_binding_without_contract_version_is_refused`.
4. **Gate record.** Original suite: 92 Rust / 14 SQLite / 93 Python passed. Independent boundary closure: 97 Rust / 17 SQLite / 95 Python passed, 0 failed, plus the explicit CLI positive/negative smoke below and cloud CI run `50605651779` on `0e63c33` (ubuntu-latest, windows-latest, corpus-reproducibility all success). Both records are kept distinct in `evidence/FAILOVER_DRILL.md` §5.

#### 4.6 P1 closure: trusted snapshot provenance, production signing, audit coverage and read-fault semantics (2026-12-20)

The P1 review items from §4.5's follow-up are now implemented and frozen as failing-first regression tests:

1. **Signed events and production signing gate (P1.1).** `EventSigner` signs every committed V2 event; `KernelSession(signing_key_path=...)` validates the key file against the keyring, `KernelAuthority` requires `ADLRSI_KERNEL_SIGNING_KEY` and `session.signing_enabled()` in production, and production Python `verify_jsonl` refuses `hash_only`. Key rotation is verified by `(signer, key_version)` without cross-version fallback. Contract version bumped to `adr-011-p1-signed-evidence-v3`. Tests: `p1_signed_evidence` (AR-SIG-01..04) and FIDES `test_p1_signed_commits_full_verify_and_keyring_binding` / `test_p1_production_gate_requires_signing_and_refuses_hash_only`.
2. **Snapshot provenance and authenticated `audit diff` (P1.1).** Snapshots carry an Ed25519 provenance over `(stream_id, stream_version, head_hash)` in a separate `SNAPSHOT_DOMAIN_V2` with length-prefixed stream id; `audit diff` requires metadata + provenance in full mode and reports explicit failures (`snapshot_unsigned`, `snapshot_metadata_missing`, `snapshot_stream_mismatch`, `snapshot_version_mismatch`, `snapshot_provenance_malformed`, `snapshot_key_missing`, `snapshot_signature_invalid`, `head_mismatch`). `hash_only` reports `not_verified_hash_only` but still rejects metadata mismatch. Tests: `p1_cli_signed_evidence` and `ar_sig_04_snapshot_provenance_binds_stream_version_and_head`.
3. **Store read faults and coverage (P1.2).** `EventStore` reads return `Result` in both backends; corrupt rows, missing tables and poisoned locks become errors (`ValueError` / `StoreError` at the binding), never empty collections or `None`. Shared resources emit `resource.claimed` / `resource.released` events ordered before task events and folded into resource state; non-V2 event schemas are `unsupported` with `unsupported_schema_version`. Tests: `p1_fault_semantics` (SQLite), `p1_audit_coverage`, FIDES `test_p1_sqlite_read_faults_raise_in_python`.
4. **Gate record.** P1 closure: **105 Rust / 19 SQLite / 98 Python (7 skipped)** passed, 0 failed; shadow report zero divergence; canonical digest `9608943e…b6c2` unchanged. P0 closure remains 97 / 17 / 95. Records kept distinct in `evidence/FAILOVER_DRILL.md` §6.
5. **Cloud CI observation.** Core push `1e11941` triggered run `50609619473`: attempt 1 failed only because the workflow checked out FIDES before the P1 FIDES commit reached GitHub (old `adr-011-tenant-scoped-v2` expected version vs new `adr-011-p1-signed-evidence-v3` binding); after FIDES push `d87c7fc`, rerun attempt 2 passed all three jobs — `corpus-reproducibility`, `test (ubuntu-latest)`, `test (windows-latest)`. FIDES `d87c7fc` / `6a3ee42` (ruff format): Compliance Ready success, test-fast 3.10–3.13 success, test-slow and benchmark success; ruff check/format clean; the separate FIDES CI `lint` job still reports 15 mypy errors in 3 files (baseline typing debt, not fixed by this round) — recorded honestly, not claimed green.

#### 4.7 P1.3 external transparency archive: append-only checkpoints with Merkle proofs (2026-12-20)

The blueprint's external-witness item is implemented as a verifiable archive rather than a new service dependency:

1. **Archive contract (ADR-013).** `agentrsi-transparency` defines `agentrsi.transparency-archive.v1`: ordered entries chaining `(checkpoint_id, stream_heads, checkpoint_digest, prev_entry_hash, entry_hash, witness_signatures)` plus a witness-signed `tree_head`. Entry hashes bind the log id, index, previous hash, checkpoint id and canonical checkpoint digest with length prefixes; tree heads, checkpoints and snapshots use separate signing domains.
2. **Merkle inclusion and consistency.** A domain-separated RFC 6962-style tree gives compact bottom-up inclusion proofs and append-only consistency proofs against a prior signed tree head; rollback, equivocation and forged roots fail closed. Unit tests brute-force all indices/sizes (inclusion up to 24 leaves, consistency up to 20 plus power-of-two and right-edge shapes).
3. **Verification CLI.** `agentrsi audit verify-archive --archive <file> [--keyring <file>] [--min-witnesses <n>] [--checkpoint <file>] [--prior-tree-head <file>]` reports `pass` / `fail` / `missing_evidence` / `unsupported` and exits non-zero on anything but `pass`. Missing keyring/keys or under-quorum signatures are `missing_evidence`; tampering, missing checkpoints, rollback and equivocation are `fail`; unknown schema is `unsupported`. Optional `--checkpoint` proves Merkle inclusion of a checkpoint; optional `--prior-tree-head` proves the log only appended entries since that signed head.
4. **Evidence and tests.** `evidence/transparency_archive.json` is regenerated deterministically by `cargo run -p agentrsi-transparency --example build_runbook_archive` (CI diffs it). Tests: crate unit tests (12: Merkle brute-force + archive verification), `p1_transparency_archive` (3 conformance), `p1_cli_transparency` (3 CLI). Gate record: **123 Rust / 19 SQLite / 98 Python (7 skipped)** passed, 0 failed; shadow report zero divergence; canonical digest `9608943e…b6c2` unchanged.
5. **Cloud CI observation.** Core push `b1c4630` triggered run `50627954094`: all three jobs — `corpus-reproducibility`, `test (ubuntu-latest)`, `test (windows-latest)` — succeeded on attempt 1, including the P1.3 suites, transparency-archive regeneration with zero diff and `audit verify-archive` positive/negative smoke on both platforms.
6. **Not claimed closed.** Witness key independence/custody, remote tree-head mirroring / gossip and witness quorum policy remain operational controls.

#### 4.8 R5 closure: PostgreSQL multi-instance/RLS and signed supply-chain gates (2026-12-21)

1. **PostgreSQL store (`agentrsi-store-postgres`, ADR-014).** Originally a separate workspace crate; promoted into the root workspace in P2.0 so the PyO3 session can use it, with `#![forbid(unsafe_code)]`. Schema version 2 is installed explicitly by `install_schema(&mut Client)` (idempotent, advisory-locked, creates tables, RLS policies, the `agentrsi_app` role and least-privilege grants); `connect`/`from_client` validate the version and never migrate (missing/unknown → `PostgresStoreError::Schema`). Six tenant tables (`streams`, `events`, `commands`, `decision_evidence`, `audit_records`, `snapshots`) enable and force row-level security keyed on `current_setting('agentrsi.tenant', true)`; every store operation sets the tenant transaction-locally, and SQL predicates carry `tenant_id` explicitly so owner/superuser connections (which bypass RLS) are still isolated by the Rust layer. `append` runs in one READ COMMITTED transaction with advisory locks keyed by `("stream", tenant, stream_id)` (then sorted resource ids) so multiple instances serialize per stream and idempotent replay precedes version checks. `audit_records()` is engine-global and returns empty under `agentrsi_app` (RLS); tenant-scoped reads use `audit_records_for`. Faults never masquerade: corrupt rows/JSON/hashes → `InvalidChain`/`Other`, missing tables/DB errors → `StorageUnavailable`, constraint violations → `Conflict`; rejected commands create no stream; failed commits roll back all seven tables and never consume audit sequence numbers.
   - Tests: `pg_store_contract` 4, `pg_atomicity` 4 (constraint-failure trigger injection on every table, two-instance append races with `Barrier`, per-stream audit chains, reconnect + third-instance replay), `pg_rls` 4 (raw SQL cross-tenant denial, app-role store scoping, owner bypass vs Rust checks, missing tenant setting fail-closed), `pg_faults` 3 (schema install/refusal, corrupt rows, dropped tables) — **15 passed, 0 failed** on PostgreSQL 16.2 (`AGENTRSI_POSTGRES_TEST_URL=postgresql://postgres@127.0.0.1:55432/postgres`). CI adds a `postgres-store` job with a `postgres:16` service container; both CI and local runs require a live server (no silent skip).
2. **Supply-chain gates (ADR-015).** `golden/generate_sbom.py` deterministically emits CycloneDX 1.5 `evidence/sbom.cdx.json` from the two committed `Cargo.lock` files (root workspace and standalone SQLite; PostgreSQL is a root-workspace member since P2.0): 160 components (17 local crates with MIT license + 143 registry crates with SHA-256 checksums), 229 lock entries, crates.io-only sources enforced; `--check` must be byte-identical in CI and release builds. `deny.toml` + cargo-deny 0.22.3 enforce license allow list, wildcard bans, registry-only sources and RustSec advisories across all three manifests; `golden/check_licenses.py` re-applies the same license allow list offline over `cargo metadata`. The advisory scan found real issues that were fixed by upgrades: `pyo3 0.22.6 → 0.29.3` (RUSTSEC-2025-0020, RUSTSEC-2026-0177; binding `abi3-py39`, no source changes), `rusqlite 0.32.1 → 0.41.1` / `libsqlite3-sys 0.30.1 → 0.39.1` (RUSTSEC-2026-0459 / CVE-2026-119375; bundled SQLite 3.54.1), `postgres 0.19.9 → 0.19.15` / `tokio-postgres 0.7.12 → 0.7.19` / `postgres-protocol 0.6.8 → 0.6.13` (RUSTSEC-2026-0178/0179/0180). MSRV rises to 1.89. Only `RUSTSEC-2026-0620` (`curve25519-dalek` 4.1.3 AVX-512 backend, no fixed release) is ignored, with rationale that releases are built on stable Rust.
3. **Signed release manifest.** `agentrsi-crypto::release_manifest` signs the raw manifest bytes with Ed25519 in the separate domain `AgentRSI/release-manifest/v1`; strict JSON parsing rejects unknown fields, wrong schema/domain/algorithm, bad hex and duplicate key ids. Verification distinguishes `MissingEvidence` (unregistered key id) from `Fail` (public-key mismatch, manifest digest mismatch, invalid signature). CLI: `cargo run -p agentrsi-crypto --example release_manifest -- sign|verify|pubkey ...` prints `pass` only on success and exits non-zero with `missing_evidence`/`fail` otherwise. Deterministic drill evidence (`evidence/release_manifest_drill.json`, `.sig.json`, `release_manifest_keyring.json`) is regenerated with a public test seed and the drill asserts: valid → `pass`, tampered manifest → `fail` (`manifest sha256 mismatch`), unregistered key → `missing_evidence`, flipped signature → `fail` (`signature invalid`). Rust tests `ar_sc_01_*` (3) cover the same matrix plus cross-domain and malformed-record cases. `.github/workflows/release.yml` runs on `v*` tags: builds per OS, checks the SBOM, produces `SHA256SUMS` + manifest via `golden/build_release_manifest.py`, signs with `RELEASE_SIGNING_KEY_HEX` (missing secret fails closed), verifies the signature, attests binaries/manifest/SBOM with GitHub OIDC build provenance and publishes the release.
4. **Gate record.** **126 Rust / 19 SQLite / 15 PostgreSQL / 98 Python (7 skipped)** passed, 0 failed; shadow report zero divergence; canonical digest `9608943e…b6c2` unchanged; regenerated kernel/checkpoint/transparency evidence has zero diff; SBOM `--check` pass; `check_licenses.py` pass (180 packages); cargo-deny `advisories ok, bans ok, licenses ok, sources ok` on all three manifests; supply-chain drill all assertions pass and evidence bytes are reproducible.
5. **Not claimed closed.** Release workflow first real tag run, release-key HSM custody/rotation, PyO3 wheel signing/SBOM, GitHub-attestation independence, production PostgreSQL operations (superuser-free deployment, TLS, single-primary failover drill, data migration), and `RUSTSEC-2026-0620` until patched remain open. Cloud CI on push `e029521` (run `50642087173`) passed all five jobs - `test (ubuntu-latest)`, `test (windows-latest)`, `corpus-reproducibility`, `postgres-store`, `supply-chain`; details in `evidence/FAILOVER_DRILL.md` §8.4. FIDES `0aedb12` runs `50636116716` (CI) and `50636116625` (Compliance Ready Check) also passed.

#### 4.9 P0.4 tenant audit identity closure (2026-12-21)

Independent probes with two tenants reusing the same `stream_id`, version and
event id (`evt-8c7ce380ca7a-1`) exposed three gaps outside storage isolation:
event-id-only addressing in `audit explain`, mixed-tenant proof export, and a
checkpoint digest that collapsed tenants because sort heads omitted tenant.
All three are now fixed at the audit/CLI/checkpoint layer:

1. **Composite identity everywhere.** `AuditReport.tenant` is explicit and
   `verify_jsonl` groups by `(tenant, stream_id)`. `audit replay` / `diff` /
   `export-proof` reject ambiguous same-stream cross-tenant input unless
   `--tenant` is supplied; `audit explain` fails closed on colliding event ids
   unless `--tenant` (and optionally `--stream`) selects exactly one; proof
   export contains only the selected tenant's hashes. Historical events keep
   their original hashes and ids.
2. **Checkpoint V3 and snapshot V3.** `CheckpointHeadV3` binds
   `(tenant, stream_id, stream_version, head_hash)`, sorts by all four fields,
   and hashes/signs under new `CHECKPOINT_DOMAIN_V3`; snapshot provenance uses
   `SNAPSHOT_DOMAIN_V3`. V2 algorithms and golden evidence remain unchanged
   and readable; changing only a tenant field changes the digest and breaks
   old witness signatures and inclusion proofs. Legacy V2 checkpoints/archives
   that repeat a stream id without tenant identity return `unsupported` /
   `ambiguous_tenant_identity` rather than guessing.
3. **Transparency archive V3.** `agentrsi.transparency-archive.v3` stores V3
   head objects and uses new V3 entry/tree-head domains for entry chains,
   inclusion/consistency proofs and witness signatures; `.v1` stays read-only
   compatible. See ADR-011 §12 and ADR-013.
4. **Tests.** New probes cover same stream/version/event-id across tenants,
   ambiguous explain/export/replay failure, tenant-isolation of exported
   hashes, all V3 head permutations, tenant-only digest/signature/inclusion
   invalidation, V2 golden compatibility, and same-event-id safety in memory,
   SQLite and PostgreSQL store suites (`p04_tenant_audit_identity`, audit /
   evolution / transparency unit tests, store suites). `KERNEL_CONTRACT_VERSION`
   is bumped to `adr-011-p0.4-tenant-audit-v4` because reports now expose the
   tenant field.
5. **Local gate record.** 134 Rust / 20 SQLite / 16 PostgreSQL / 98 Python
   (7 skipped) passed; shadow report zero divergence; `cargo fmt --check` and
   `clippy -D warnings` clean for the workspace and both standalone store
   crates. Cloud CI run `50713532594` passed all five jobs (`test` on Ubuntu
   and Windows, `corpus-reproducibility`, `postgres-store`, `supply-chain`);
   FIDES run `50713456212` also passed all jobs.

#### 4.10 P2.0 progress: tenant-scoped audit API (2026-12-21)

1. **Store contract.** `EventStore::audit_records_for(&TenantId)` is now part
   of the trait and implemented by memory, SQLite and PostgreSQL. PostgreSQL
   uses both RLS and an explicit `tenant_id = $1` predicate so owner/superuser
   connections cannot leak through the tenant-scoped API.
2. **Binding/Python.** `KernelSession.audit_records_for_json(tenant)` is
   exported by PyO3; `KernelAuthority.audit_records(tenant=None)` uses it when
   a tenant is supplied and preserves the global operator read otherwise.
   Binding contract version is now `adr-011-p2.0-tenant-audit-v5`.
3. **Tests.** Memory, SQLite and PostgreSQL tenant tests assert per-tenant
   audit reads; the FIDES cross-tenant probe checks the binding method. Local
   gate remains 134 Rust / 20 SQLite / 16 PostgreSQL / 98 Python (7 skipped),
   shadow zero divergence.
4. **Still open for full P2.0.** PostgreSQL as an authoritative PyO3/service
   host, a trusted tenant-aware outbox consumer, and SQLite→PostgreSQL replay
   migration. This entry is a progress record, not P2.0 acceptance.

#### 4.11 P2.0 progress: PostgreSQL authoritative PyO3 session (2026-12-21)

1. **Workspace promotion.** `agentrsi-store-postgres` is now a root workspace
   member (it was a standalone workspace, which made it impossible to use as
   an `agentrsi-py` path dependency). Its live-database test targets are
   gated by the `postgres-integration` Cargo feature so the ordinary
   `cargo test --workspace --all-targets` still needs no database server; the
   `postgres-store` CI job runs the feature-gated store suite and a live
   Python PyO3 session smoke test (`test_postgres_session.py`) after building
   the binding and installing the schema with the `install_schema` example.
2. **Authoritative session.** `KernelSession` accepts `postgres_url` in
   addition to `db_path` (mutually exclusive). PostgreSQL writes go through
   the same `EventStore::append` transaction contract; a reopened session
   observes committed events and heads. Python `KernelAuthority` accepts
   `postgres_url=` or `ADLRSI_KERNEL_POSTGRES_URL`; production requires exactly
   one of SQLite/PostgreSQL, a keyring and a signing key. Binding contract
   version is `adr-011-p2.0-postgres-session-v6`.
3. **Bug found by the vertical path.** `PostgresEventStore::read_stream`
   cast `usize::MAX` to `i64` (-1), which PostgreSQL rejects as a negative
   `LIMIT`; the session's full-stream read exposed it. The limit is now
   clamped to `i64::MAX`, and the live Python smoke test exercises two tenants
   on the same stream id, commit, reopen and full stream read.
4. **Supply chain.** The stale standalone PostgreSQL `Cargo.lock` is removed;
   the SBOM generator now reads the root workspace lock plus the standalone
   SQLite lock. SBOM and signed release-manifest drill evidence were
   regenerated deterministically (new SBOM SHA-256
   `28b69e18e28f8cddfe908a3da0fb6cbe82744a3116dc285bff72994eb0dd984a`).
5. **Local gates.** 134 Rust / 20 SQLite / 16 PostgreSQL / 1 live Python
   PostgreSQL session smoke / 99 Python (7 skipped) passed; shadow report zero
   divergence; fmt, clippy and the static gates pass. This is a progress
   record: the trusted tenant-aware outbox consumer and
   SQLite→PostgreSQL replay migration remain open for full P2.0 acceptance.

#### 4.12 P2.0 progress: tenant-aware outbox consumer (2026-12-21)

1. **Tenant outbox identity.** `OutboxMessage.tenant` is explicit and
   persisted. SQLite (`user_version = 3`) and PostgreSQL (`SCHEMA_VERSION = 3`)
   key outbox rows by `(tenant_id, message_id)` and add `claimed_by`. Legacy
   v2 outbox rows are migrated on open/install only when the tenant can be
   derived unambiguously from stream ownership or the tenant-prefixed message
   id; ambiguous rows stay under the empty tenant and cannot be claimed by a
   valid tenant.
2. **Lease/ack API.** `EventStore` gains `outbox_for`, `claim_outbox`,
   `ack_outbox` and `fail_outbox`. Claims increment attempt counts and move
   `available_at` to the lease expiry; stale consumers cannot ack/release a
   reclaimed message. Memory, SQLite and PostgreSQL implement the same
   semantics (PostgreSQL uses `FOR UPDATE SKIP LOCKED`).
3. **Runtime consumer.** `agentrsi_runtime::OutboxConsumer` leases one message
   batch for one tenant, invokes a destination handler, acknowledges successes
   and releases failures for retry. The existing single-writer service remains
   unchanged.
4. **Binding/Python.** PyO3 exports `outbox_for_json`, `claim_outbox_json`,
   `ack_outbox` and `fail_outbox`; `KernelAuthority.outbox(tenant=None)`
   selects the tenant-scoped read when requested. Binding contract version is
   `adr-011-p2.0-outbox-v7`.
5. **Tests.** Memory consumer lifecycle (`ar_ten_08`), SQLite/PostgreSQL
   lease/ack/tenant isolation (`ar_st_06`, `pg_st_06`) and v2→v3 outbox
   migrations (`ar_ten_09`, `pg_st_07`). Local gates: 135 Rust / 22 SQLite /
   18 PostgreSQL / 1 live Python PostgreSQL session smoke / 99 Python
   (7 skipped); shadow zero divergence; fmt and clippy pass.
6. **Still open at this milestone (closed in 4.13).** SQLite→PostgreSQL replay
   migration.

#### 4.13 P2.0 complete: SQLite→PostgreSQL replay migration (2026-12-21)

1. **Consistent source snapshot.** `SqliteEventStore::export_migration` reads
   all kernel tables in one deferred read transaction and preserves raw
   receipt, evidence, audit and outbox bytes plus audit/outbox insertion order.
2. **Atomic verified import.** `PostgresEventStore::import_migration` copies
   streams, events, commands, decision evidence, audit records, outbox, resource
   locks, snapshots and policy revisions in one PostgreSQL transaction. It
   re-exports the target, compares a deterministic migration digest and commits
   only on an exact match. A non-empty different target is refused; an identical
   re-run returns `already_migrated`. Migration requires a schema owner,
   superuser or BYPASSRLS connection.
3. **Binding.** PyO3 exports `migrate_sqlite_to_postgres_json(sqlite_path,
   postgres_url)` returning the migration report; binding contract version is
   `adr-011-p2.0-migration-v8`.
4. **Tests.** `pg_mig_01` performs a real SQLite→PostgreSQL migration and
   verifies all tables, digest equality, idempotent re-run, non-empty target
   refusal and rollback after a forced mid-import constraint failure. A live
   Python E2E also migrated a KernelSession SQLite stream and compared state,
   events, audit and outbox with PostgreSQL.
5. **Local gates.** 135 Rust / 22 SQLite / 19 PostgreSQL / 1 live Python
   PostgreSQL session smoke / 99 Python (7 skipped); shadow zero divergence;
   canonical digest matches; fmt and clippy pass.
6. **P2.0 scope is now complete.** Remaining work for subsequent milestones is
   P2.1 pre-production deployment (real secret management, managed PostgreSQL
   operations and release engineering).

---

## Architecture as Landed

```text
┌──────────────────────────────────────────────────────────────┐
│ Python / CLI / (future REST, MCP) / Experiments              │
│ LLM, RealFix, SWE-bench, RDF, Embedding, tools               │
└───────────────────────────┬──────────────────────────────────┘
                            │ Command / Query / PyO3 binding
┌───────────────────────────▼──────────────────────────────────┐
│ Runtime: KernelSession, EnvelopeFactory, idempotency, OCC,   │
│ Saga, Outbox consumer, quotas, KernelService                 │
└───────────────────────────┬──────────────────────────────────┘
                            │ pure calls
┌───────────────────────────▼──────────────────────────────────┐
│ Authoritative Rust Kernel                                    │
│   decide  -> domain events + typed audit + outbox intents    │
│   fold    -> deterministic state                             │
│   verify  -> structural / hash / signature / semantic report │
└───────────────────────────┬──────────────────────────────────┘
                            │ EventStore trait / SnapshotStore
┌───────────────────────────▼──────────────────────────────────┐
│ Persistence: InMemoryEventStore · SQLite · PostgreSQL        │
│ streams, events, commands, audit, outbox, snapshots          │
└───────────────────────────┬──────────────────────────────────┘
                            │ independent read
┌───────────────────────────▼──────────────────────────────────┐
│ Audit CLI · Projections · Read Models                        │
└──────────────────────────────────────────────────────────────┘
```

### Crate map (16 workspace members and the separate SQLite crate)

| Crate | Role | Notes |
|---|---|---|
| `agentrsi-types` | Newtypes, fixed-point values, command/event/decision/audit/Outbox types | No IO, clock or randomness; `Confidence`/`Trust` in `0..=1_000_000` |
| `agentrsi-codec` | `CanonicalV1Legacy`, `CanonicalV2`, input limits | Replays Python `json.dumps` bytes; rejects oversized / over-nested / over-long input |
| `agentrsi-crypto` | SHA-256, domain-separated Ed25519, Merkle, release-manifest signing | Merkle duplicates odd leaves to match Python; `release_manifest` module signs/verifies release manifests under `AgentRSI/release-manifest/v1` |
| `agentrsi-engine` | Pure `decide` / `fold` / `replay`, `Aggregate` trait | `#![forbid(unsafe_code)]`, no IO, no clock |
| `agentrsi-governance` | Task state machine, seven gates, rework counting, resource flows, anchors | Also `crdt` max-join semilattice with commutativity / associativity / idempotence tests |
| `agentrsi-evolution` | Strict dominance, Scorecard, approval domains v2, commit–reveal, checkpoint digest | `strict-dominance-v1` comparator |
| `agentrsi-attestation` | EXECUTE / ATTEST / CHALLENGE, execution receipts, phase checks | Receipts bind input/output commitments, governance anchor and attestation root |
| `agentrsi-store` | `EventStore` trait + in-memory store | Atomic append, command idempotency, OCC, no partial chain on failure |
| `agentrsi-store-sqlite` | SQLite persistence (7 tables) | Standalone workspace (needs a C compiler); `rusqlite 0.41.1` / SQLite 3.54.1 bundled |
| `agentrsi-store-postgres` | PostgreSQL persistence, row-level security and advisory locks | Workspace member, schema v3, opt-in integration tests |
| `agentrsi-runtime` | `EnvelopeFactory`, command execution, Saga, Outbox consumption, quotas, `KernelService` | Sync boundary; tenant assertions; idempotent consumer |
| `agentrsi-projections` | Rebuildable read models (e.g. task projection) | Never authoritative |
| `agentrsi-audit` | L1 structure, L2 hash, L3 signature, L4 semantics, L6 projection consistency | Report statuses: `pass` / `fail` / `missing_evidence` / `unsupported` |
| `agentrsi-transparency` | Append-only witness-signed checkpoint archive, Merkle inclusion/consistency proofs, tree-head signatures | `agentrsi.transparency-archive.v1`; separate leaf/node/entry/tree-head signing domains; rollback and equivocation fail closed |
| `agentrsi-cli` | `agentrsi audit verify / replay / explain / export-proof / diff / verify-checkpoint / verify-archive` | Non-zero exit on any non-pass |
| `agentrsi-py` | PyO3 migration binding | `decide_json`, `fold_json`, `verify_jsonl_binding`, `legacy_hash_json`, `KernelSession` |
| `agentrsi-conformance` | Golden vectors, 116-event corpus, property and differential tests | Works with `FIDES/` checkout or sibling oracle |

Dependency direction:

```text
types → codec → crypto → engine → governance / evolution / attestation
                                ↑
                     runtime → projections
                        ↑
             store (trait) ← store-sqlite / store-postgres
                        ↑
           audit / cli / py / conformance
```

---

## Quick Start

### Build and test (portable)

The conformance tests use the Python reference implementation. For a fresh setup, use a Python virtual environment and place the two checkouts side by side. If both repositories are already present, start the build in `agentrsi-core/`.

```bash
git clone https://github.com/sunnyang1/agentRSI.git FIDES
git clone https://github.com/sunnyang1/agentrsi-core.git
python -m pip install -e "./FIDES[dev]"
cd agentrsi-core
```

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings -D clippy::dbg_macro -D clippy::todo -D clippy::unimplemented
cargo test --workspace --all-targets
cargo build -p agentrsi-cli
cargo build -p agentrsi-py
```

The conformance crate expects the Python oracle in `FIDES/` (as CI checks it out) or in a sibling `../FIDES` directory. The golden scripts resolve the path through `CORE/FIDES` or the sibling layout.

### Windows local development notes

The original development host had no MSVC linker, so it used the GNU toolchain with a short target path to avoid MAX_PATH problems:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR=/c/ars
cargo +stable-x86_64-pc-windows-gnu test --workspace
cargo +stable-x86_64-pc-windows-gnu clippy --workspace --all-targets -- -D warnings
cargo +stable-x86_64-pc-windows-gnu fmt --all -- --check
```

### SQLite store crate (separate workspace)

`agentrsi-store-sqlite` is excluded from the main workspace because `rusqlite/bundled` requires a C compiler. Linux CI and Windows CI with MSVC build it directly:

```bash
cargo test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml
```

On the original Windows host without MSVC, `pip install ziglang` provided a `zig cc` shim (`gcc.exe` / `ar.exe` proxies that filter MSVC-style flags and disable default UBSan), after which the crate built and passed:

```bash
export CC="C:/ars/cshim/gcc.exe" AR="C:/ars/cshim/ar.exe"
export CARGO_TARGET_DIR=/c/ars-sqlite
cargo +stable-x86_64-pc-windows-gnu test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml
# 3 baseline + 4 store-contract + 7 atomicity/failure-injection + 3 tenant-isolation/migration + 2 read-fault semantics = 19 passed
# baseline: snapshot_roundtrip / sqlite_append_is_idempotent_and_atomic / sqlite_detects_version_conflict
```

### PostgreSQL store crate (workspace member)

The [PostgreSQL crate](crates/agentrsi-store-postgres/Cargo.toml) builds with the workspace. The default workspace test command does not need a database. To run the integration suite, point `AGENTRSI_POSTGRES_TEST_URL` at a disposable test database and enable the `postgres-integration` feature.

```bash
# Example for an isolated local PostgreSQL test service
export AGENTRSI_POSTGRES_TEST_URL='postgresql://postgres@127.0.0.1:5432/postgres'
cargo test -p agentrsi-store-postgres --features postgres-integration
```

The [CI workflow](.github/workflows/ci.yml) runs the suite against PostgreSQL 16. The [operations guide](docs/RUNBOOKS.md) covers schema installation, roles and row-level security.

### Supply chain: SBOM, dependency policy and release manifest signing

```bash
python golden/generate_sbom.py --check     # deterministic CycloneDX 1.5 SBOM vs evidence/sbom.cdx.json
python golden/check_licenses.py           # offline license allow-list gate from deny.toml
cargo deny --manifest-path Cargo.toml check licenses bans sources advisories
cargo deny --manifest-path crates/agentrsi-store-sqlite/Cargo.toml check licenses bans sources advisories
cargo deny --manifest-path crates/agentrsi-store-postgres/Cargo.toml check licenses bans sources advisories
cargo build -p agentrsi-crypto --example release_manifest
python golden/supply_chain_drill.py        # deterministic drill evidence + negative cases
```

Details in `docs/ADR-015-SUPPLY-CHAIN.md`, runbook in `docs/RUNBOOKS.md` §7. The tag-triggered `.github/workflows/release.yml` requires the `RELEASE_SIGNING_KEY_HEX` repository secret and fails closed without it; it has not yet been exercised on a real tag.

### PyO3 wheel and Python binding

```bash
# Build wheel (requires maturin in the active Python)
RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu python -m maturin build \
  --manifest-path crates/agentrsi-py/Cargo.toml -o /c/ars/wheels

# Offline install into the FIDES venv
FIDES/.venv/Scripts/python.exe -m pip install --no-index --no-deps --force-reinstall \
  /c/ars/wheels/agentrsi_py-0.1.0-cp38-abi3-win_amd64.whl
```

Without maturin, `python golden/binding_path.py` locates the built library (`agentrsi_py.dll` → `agentrsi_py.pyd` on Windows, `*.so` on POSIX) and prints a directory that can be put on `PYTHONPATH`. CI uses the same helper.

Run the Python suite through the binding:

```bash
cd FIDES
PYTHONPATH="<binding dir>" ./.venv/Scripts/python.exe -m pytest -q \
  --basetemp=<workspace>/agentrsi-core/evidence/_ptmp \
  tests/test_rust_kernel_binding.py tests/test_kernel_authority_cutover.py \
  tests/test_kernel_adversarial.py \
  tests/test_maat_governance.py tests/test_agents_task.py \
  tests/test_canonicalization.py tests/test_merkle.py tests/test_crdt_proofs.py
# 98 passed, 7 skipped (81 pre-existing + 12 prior adversarial + cross-tenant + stale-binding + 3 P1 signing/production/fault cases)
```

> On the sandboxed Windows host, pytest's default `tmp_path` cleanup trips a `safe-delete` guard; using `--basetemp` inside the workspace produces the complete summary line. CI has no such restriction.

---

## Command Flow and Audit

1. A client submits a command (actor, tenant, `command_id`, `expected_version`, `correlation_id`, `causation_id`, policy ref, payload).
2. Runtime folds the stream's state from the Rust store and calls the pure `decide`, producing domain events, typed audit records and Outbox intents — or a typed rejection.
3. Runtime builds canonical V2 envelopes (`EnvelopeFactory`), hashes/signs them, and asks the store to append atomically. OCC rejects stale versions; a repeated `command_id` with the same request hash returns the original receipt; a different payload conflicts.
4. Rejections produce zero domain events; optional `GovernanceDecisionRecorded` records go to `audit:<engine>`.
5. Projections are rebuilt by folding the event stream. They are read models, never facts.

### CLI audit subcommands

```bash
BIN=target/debug/agentrsi   # or /c/ars/debug/agentrsi.exe

# Legacy read-only fixture
$BIN audit verify --store evidence/v2_stream.jsonl
$BIN audit replay --stream task:t1 < evidence/v2_stream.jsonl

# Rust-authored multi-event stream with required policy snapshot.
# Events are signed by did:key:runbook-writer@1; full mode requires the keyring.
$BIN audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json \
  --keyring evidence/kernel_keyring.json
$BIN audit replay --stream task:runbook-v2 --policy evidence/kernel_policy.json \
  --keyring evidence/kernel_keyring.json < evidence/kernel_stream_v2.jsonl
# Legacy unsigned fixtures / explicit legacy verification still require --mode hash_only.
$BIN audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json --mode hash_only

# Verify the whole replay stream (order/version/forward chain/hashes/semantic fold/policy/signatures),
# check snapshot metadata + provenance signature, then compare its head with the snapshot.
# Any violation exits 1 with consistent:false + first_divergence; --mode hash_only is explicit
# legacy opt-in that reports snapshot_provenance=not_verified_hash_only and still checks metadata.
$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json \
  --policy evidence/kernel_policy.json --keyring evidence/kernel_keyring.json \
  < evidence/kernel_stream_v2.jsonl

# Transparency checkpoint with witness signatures (missing keyring/signatures => missing_evidence, exit 1;
# bad signature, tampered digest or checkpoint id => fail, exit 1)
$BIN audit verify-checkpoint --checkpoint evidence/checkpoint.json \
  --keyring evidence/checkpoint_keyring.json

# Append-only transparency archive: entry chain + Merkle root + witness quorum,
# optional checkpoint inclusion proof and optional consistency with a prior signed head
$BIN audit verify-archive --archive evidence/transparency_archive.json \
  --keyring evidence/checkpoint_keyring.json \
  --checkpoint evidence/checkpoint.json
```

Behavior guarantees:

- Missing `--policy` for a stream whose events carry `policy_ref` returns `missing_evidence` and exit code 1; events are still structurally/hash verified.
- A policy whose `policy_ref` does not match the events returns `fail` with `first_divergence.error_code = policy_ref_mismatch`.
- Empty input, malformed JSONL, missing target streams and malformed snapshots all exit non-zero; `audit verify` computes every report before printing anything, so a mixed stream (valid lines + one bad line) exits 1 and stdout never contains `"status":"pass"`.
- `audit diff` first runs full stream verification (L1 order/version/duplicate/forward chain, L2 hashes, L4 independent semantic fold, L5 policy and keyring checks) and then compares `replay_head` with `snapshot_head`. In full mode it also requires snapshot `stream_id`/`stream_version` and a provenance signature over `(stream_id, stream_version, head_hash)` verified with `--keyring` (separate `SNAPSHOT_DOMAIN_V2`). Any failure prints `consistent:false` with `first_divergence` and exits 1. Reordering or editing any middle event fails even when the last event hash is unchanged.
- Event signatures are verified against a versioned keyring (`{signer, key_version}` lookup, no fallback across versions). Without `--mode hash_only`, unsigned events are `missing_evidence`; a bad signature is `fail`; an unknown schema version is `unsupported` (`unsupported_schema_version`).
- Store read faults (corrupt rows, missing tables, poisoned locks) are typed errors, never empty lists/`None`; `KernelSession.commit` reports an idempotency-lookup store failure as rejected `StoreError`.
- Python-side equivalent: `agentrsi_py.verify_jsonl_binding(jsonl_path, json.dumps({"policy": policy, "keyring_path": keyring_path}))`; pass `{"mode": "hash_only"}` to opt into legacy hash-only verification (refused by production `KernelAuthority`).

### KernelSession (authoritative write path)

`KernelSession` is the PyO3 single-writer session used by `FIDES/adl_lite/kernel_authority.py`. One commit performs, inside one store transaction: idempotent-receipt lookup → version check → `decide` with the validated `DecisionContextSnapshot` → canonical V2 envelope with real `recorded_at` → per-event fold/replay verification → atomic append of events, stream head, command receipt, decision evidence, audit records, Outbox messages and resource updates → return the full receipt.

- **Persistence:** pass `db_path=` (or `ADLRSI_KERNEL_DB`) for SQLite, `:memory:` for an in-memory store. SQLite commits are a single `IMMEDIATE` transaction with failure injection tests proving all-or-nothing rollback. `journal_path=` / `ADLRSI_KERNEL_JOURNAL` is rejected at startup: JSONL journal is export / offline-audit format only (ADR-011).
- **Idempotency:** a repeated `command_id` with the same request fingerprint returns the original receipt (`replay_from_cache: true`) and events without writing again; the same `command_id` with a different fingerprint fails with `DuplicateCommandDifferentPayload`. Receipt lookup precedes version checks, so retried rejections return the original rejection and decision hash; rejected commands never create stream rows or events.
- **Decision evidence:** accepted commands persist the decision hash, events, Outbox intents and audit records under `decision_hash`; rejected commands persist a rejection record with a non-zero `decision_hash`. Receipts, evidence, audit `record_hash` and per-stream sequences are consistent.
- **Tenant namespace:** the store contract keys streams, heads, events and snapshots by `(tenant, stream_id)` and audit records by `(tenant, audit_id)` in both memory and SQLite. `AppendRequest.tenant` must be non-empty and equal every event's `content.tenant`; foreign-tenant append/read/replay is rejected at the store layer. Rejection audit ids are deterministic per tenant (`audit-{tenant}-{command_id}`), so the same `command_id` in two tenants yields independent receipts and audit rows. `KernelSession` read helpers (`head_json`, `stream_events_json`, `state_json`) take an optional tenant argument defaulting to `research`. SQLite migrates legacy v1 rows to `PRAGMA user_version = 2` on open (rebuilding tables with tenant composite keys, preserving old `streams.tenant_id`).
- **Signing and snapshot provenance (P1):** `KernelSession(signing_key_path=...)` loads `{"signer", "key_version", "private_key_hex"}`, validates it against the keyring, and signs every committed event (`signatures` with domain-separated Ed25519 over the event hash); `session.signing_enabled()` reports the mode. Snapshots are authenticated separately: `sign_snapshot` / `verify_snapshot_signature` bind `(stream_id, stream_version, head_hash)` in `SNAPSHOT_DOMAIN_V2` with a length-prefixed stream id, and `audit diff` enforces metadata + provenance in full mode.
- **Read-fault semantics (P1):** store reads (`audit_records`, `outbox`, `command_record`, `decision_evidence`) return `Result`; errors surface as `StorageUnavailable` / `Other` in Rust and `ValueError` / rejected `StoreError` in Python, never as empty collections or `None`.
- **Binding contract version:** `agentrsi_py.KERNEL_CONTRACT_VERSION` is exported by the PyO3 module and checked against `EXPECTED_KERNEL_CONTRACT_VERSION` in `FIDES/adl_lite/kernel_authority.py::load_kernel()`; a stale `.pyd` missing or mismatching the constant is refused instead of silently used (current value `adr-011-p2.0-migration-v8`).
- **Context snapshot:** `DecisionContextSnapshot` carries `schema_version`, `policy_revision`, `known_capabilities`, `known_parents`, `active_actors` and shared `resource_state`; the kernel's gate evaluation reads only this evidence (`decision_context`), validated against the decision policy. Booleans such as `allowed` are ignored.

Production cutover contract:

- `ADLRSI_KERNEL_AUTHORITATIVE=1` makes plain `TaskRegistry` / `GovernedTaskRegistry` refuse to write (`single_writer` gate violation) and requires `ADLRSI_KERNEL_DB`, `ADLRSI_KERNEL_KEYRING` and `ADLRSI_KERNEL_SIGNING_KEY` (or explicit `db_path` / `keyring_path` / `signing_key_path`) plus the Rust binding; any missing piece, invalid/unregistered signing key or `signing_enabled() == false` fails at startup. Python `verify_jsonl` in production mode requires `full` and refuses `hash_only`.
- Authoritative writes must go through `KernelBackedGovernedTaskRegistry` (full Python precheck) backed by the Rust session; the governed registry's snapshot and a bare session with the same snapshot agree on the decision outcome (`GateViolationError` precheck vs typed kernel rejection).
- Python never constructs or accepts authoritative events directly; its `EventChain` is a projection of committed Rust envelopes, and any write without a matching Rust commit is refused.

---

## Golden Evidence and Conformance

| Evidence | What it proves |
|---|---|
| `golden/vectors.json` | Legacy hash `8342c6a7…6a1a`, rework loop count 1, Merkle root `e31dd30a…fade`, inclusion proofs reproduced in Rust |
| `golden/corpus.jsonl` + `corpus_manifest.json` | 116 legacy events / 8 scenarios exported from Python; Rust reproduces every hash and chain root |
| `golden/decisions.json` | 5 Python GateKeeper decision vectors; Rust `decide` matches allowed/gate |
| `golden/shadow_report.py` → `evidence/shadow_report.json` | Zero divergence across 5 decisions, 116 events, 7 lifecycle scenarios / 37 steps |
| `golden/cross_platform_digest.txt` | Same canonical digest `9608943e…b6c2` under 3 timezone/locale settings; CI compares ubuntu vs windows |
| `evidence/kernel_stream_v2.jsonl` + `kernel_policy.json` + `kernel_snapshot.json` + `kernel_keyring.json` | 5-event Rust-authored signed stream (`did:key:runbook-writer@1`), snapshot provenance signed by `did:key:runbook-snapshot@1`; full-mode `audit verify` / `replay` / `diff` pass with the versioned keyring; policy is required evidence |
| `evidence/checkpoint.json` + `evidence/checkpoint_keyring.json` | Checkpoint `runbook-drill-checkpoint`, digest `1d2f9e67…a951`, witness count 1, real Ed25519 witness signature verified against `did:key:runbook-witness` v1 keyring; regenerate with `cargo run -p agentrsi-evolution --example sign_runbook_checkpoint` |
| `evidence/transparency_archive.json` | Append-only archive log `did:key:runbook-transparency-log` with one entry chained to the checkpoint and a witness-signed Merkle tree head (`root_hash 5ad84d3a…cf9e`); `audit verify-archive` passes with inclusion of `evidence/checkpoint.json`; regenerate with `cargo run -p agentrsi-transparency --example build_runbook_archive` |
| `evidence/v2_stream.jsonl` | Legacy read-only fixture |

Regenerate the corpus (requires the FIDES venv / oracle):

```bash
FIDES/.venv/Scripts/python.exe golden/generate_corpus.py
# or, with the binding on PYTHONPATH:
python golden/generate_kernel_evidence.py
cargo run -p agentrsi-evolution --example sign_runbook_snapshot
cargo run -p agentrsi-evolution --example sign_runbook_checkpoint
cargo run -p agentrsi-transparency --example build_runbook_archive
python golden/shadow_report.py
```

---

## Design Decisions (ADRs)

All in `schemas/`:

| ADR | Decision |
|---|---|
| ADR-001 | Event-sourced single-writer kernel; pure `decide` / `fold` / `verify`; state is a projection |
| ADR-002 | `CanonicalV1Legacy` read-only compatibility and strict `CanonicalV2` with domain-separated hashes |
| ADR-003 | Fixed-point confidence/trust, round-half-to-even, `stream_version` ordering, no kernel clock |
| ADR-004 | Stream boundaries, atomic audit/outbox, idempotent `command_id`, optimistic concurrency, explicit Saga |
| ADR-005 | Python `CRDTState.merge` max-join is authoritative; legacy chain merge is a read-only projection |
| ADR-006 | Rejections create zero domain events and may emit typed audit records on `audit:<engine>` |
| ADR-007 | Cross-stream operations are deterministic Sagas with shared correlation/causation IDs |
| ADR-008 | Versioned approval domain binding; key versions; revocation never erases history; separation of duties |
| ADR-009 | Outbox and subscription idempotency by `message_id`; no exactly-once claim |
| ADR-010 | PyO3 binding is a migration/differential interface, not a permanent hot path |
| ADR-011 | Command receipt / evidence semantics (ids, reprocessing boundaries, evidence grades), single-transaction SQLite authority, real decision evidence and snapshot-injected gates, fail-closed CLI/checkpoints, signed checkpoints; transparency checkpoints sorted by stream ID, domain-separated, external witnesses required as evidence |
| ADR-012 | Legacy events preserved verbatim; rollback rules before/after V2 writes; per-context cutover |
| ADR-013 | External transparency archive: append-only witness-signed checkpoint log, RFC 6962-style Merkle inclusion and consistency proofs, tree-head signing domain and fail-closed verification states (`docs/ADR-013-TRANSPARENCY-ARCHIVE.md`) |

Formal mapping (Coq / TLA⁺ theorems ↔ Rust tests) lives in `schemas/FORMAL-MAPPING.md`.

---

## Documentation Index

| Path | Purpose |
|---|---|
| `docs/THREAT_MODEL.md` | STRIDE review, trust boundaries, five security invariants, residual risk register |
| `docs/RUNBOOKS.md` | Executable audit, upgrade, rollback and failover procedures |
| `docs/ADR-013-TRANSPARENCY-ARCHIVE.md` | Append-only transparency archive schema, Merkle proof algorithms, verification semantics and residual risks |
| `docs/ADR-014-POSTGRES-MULTI-INSTANCE-RLS.md` | PostgreSQL store schema, `agentrsi_app` role + RLS policies, multi-instance locking, fault semantics and residual risks |
| `docs/ADR-015-SUPPLY-CHAIN.md` | Deterministic CycloneDX SBOM, license/ban/source/advisory policy, advisory remediation, signed release manifest and release pipeline |
| `deny.toml`, `evidence/sbom.cdx.json`, `evidence/release_manifest_drill*.json`, `evidence/release_manifest_keyring.json` | Dependency policy and deterministic supply-chain evidence |
| `evidence/FAILOVER_DRILL.md` | Recorded command outputs for concurrency, idempotency, crash/recovery, checkpoint and cutover drills |
| `evidence/CROSS_PLATFORM.md` | Timezone/locale digest consistency and replay determinism evidence |
| `schemas/ADR-*.md` | Decision records |
| `schemas/FORMAL-MAPPING.md` | Theorem → test mapping |
| `golden/*.py` | Oracle export, decision vectors, evidence generation, shadow report |
| `../AgentRSI_Rust_Kernel_Rewrite_Blueprint.md` (sibling workspace) | Full rewrite blueprint, including R0–R5 phase plan and RG gates |

---

## CI

`.github/workflows/ci.yml` runs on `ubuntu-latest` and `windows-latest`:

1. Check out this repo and the `sunnyang1/agentRSI` Python oracle into `FIDES/`.
2. Install the oracle editable with pytest.
3. `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --all-targets`, plus the explicit P0/P1 suites (`p0_command_receipt`, `p0_governance_parity`, `p0_audit_fail_closed`, `p0_tenant_isolation`, `p0_cli_fail_closed`, `p1_signed_evidence`, `p1_audit_coverage`, `p1_cli_signed_evidence`), conformance tests.
4. Build `agentrsi-py`, build a maturin wheel, install it offline and import it.
5. Run the 8 Python test files through the binding (including `test_kernel_adversarial.py` and its P1 signing/production/fault cases).
6. Regenerate/verify shadow report, signed `KernelSession` evidence (`golden/generate_kernel_evidence.py` + `sign_runbook_snapshot`), the signed checkpoint (`sign_runbook_checkpoint` example), assert the regenerated evidence has no git diff, and compare the cross-platform digest.
7. Smoke-test every audit runbook command, including signed full-mode verify/replay/diff with the keyring, `hash_only` metadata checks, expected non-zero `missing_evidence` paths (full verify/diff without keyring, hash_only without policy, unsigned snapshot provenance, empty/malformed input, mixed valid+malformed verify never printing `pass`, reordered `audit diff` failing with `consistent:false`, checkpoint without keyring).
8. Test the standalone SQLite crate (`p0_store_contract`, `p0_atomicity`, `p0_tenant_isolation` including legacy v1 migration, `p1_fault_semantics`, plus baseline), check `fmt`/`clippy -D warnings` for the SQLite and PostgreSQL manifests, and build the workspace in release mode.
9. A separate `postgres-store` job starts a `postgres:16` service (`trust` auth, health check) and runs the full PostgreSQL crate suite (`pg_store_contract`, `pg_atomicity`, `pg_rls`, `pg_faults`) with `AGENTRSI_POSTGRES_TEST_URL`.
10. A separate `supply-chain` job checks SBOM reproducibility (`golden/generate_sbom.py --check`), fetches locked crates, runs `golden/check_licenses.py`, runs cargo-deny `licenses bans sources advisories` on all three manifests, runs `cargo test -p agentrsi-crypto --test release_manifest`, regenerates the deterministic signing drill and asserts `git diff --exit-code` on the SBOM and drill evidence.
11. A separate `corpus-reproducibility` job regenerates the corpus and asserts no git diff.
12. `.github/workflows/release.yml` handles `v*` tags only: per-OS release build, SBOM check, `SHA256SUMS` + release manifest, Ed25519 signature with fail-closed secret check, GitHub OIDC build provenance attestation and GitHub release publication.

---

## Core Invariants (the whole project in six lines)

1. Events are the only source of truth; state is a projection.
2. `decide` / `fold` are pure; no clock, no IDs, no IO inside the kernel.
3. Single-stream strong consistency; cross-stream work is an explicit Saga.
4. Unknown schema / missing evidence / failed signatures never silently pass.
5. There is only one authoritative writer implementation; Python is an oracle and client.
6. Audit can independently point to the first structural, hash, semantic or projection divergence.
