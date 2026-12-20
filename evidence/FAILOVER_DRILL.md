# 故障恢复演练记录

初版：2026-12-19；对抗性审查更新：2026-12-20；P0 契约/原子性/快照收尾：2026-12-20（§4）
环境：Windows / Rust `stable-x86_64-pc-windows-gnu` / `CARGO_TARGET_DIR=/c/ars`
判定原则：只记录实际执行的命令与实际输出；未执行的检查不写「通过」。

## 1. 命令与结果

### 1.1 并发追加与幂等（内存 store）

```
cargo +stable-x86_64-pc-windows-gnu test -p agentrsi-store -- --nocapture
```

实际输出（5/5 通过）：

```
test tests::competing_appends_only_one_succeeds ... ok
test tests::concurrent_appends_are_serialized ... ok
test tests::duplicate_command_different_payload_conflicts ... ok
test tests::duplicate_command_same_payload_is_idempotent ... ok
test tests::failed_append_leaves_no_partial_chain ... ok
test result: ok. 5 passed; 0 failed
```

覆盖：并发追加串行化、OCC 冲突、重复命令幂等、重复不同 payload 冲突、失败追加不留半链。

### 1.2 重放确定性

```
cargo test -p agentrsi-conformance replay_is_deterministic
```

结果：`1 passed`。相同 payload 序列两次 `replay` 得到完全相同的状态与 head hash。

### 1.3 快照恢复与 head 比对（Rust `KernelSession` 提交的多事件流）

证据由 `golden/generate_kernel_evidence.py` 用 `KernelSession` 提交 5 步流生成：

```
{"events": 5, "head_hash": "9fcf4fb867fe258f5660edc8208d78707a5d550e4cf93dbfe106d4fc8198e6d3",
 "policy_content_hash": "706598635b13021529a93f4aa8515fa32c49ebdb5666e5f276141d15bdd7c07d",
 "stream": "task:runbook-v2"}
```

审计与比对（`BIN=/c/ars/debug/agentrsi.exe`）：

```
$BIN audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json
{"stream_id":"task:runbook-v2","verified_range":[1,5],"event_count":5,
 "head_hash":"9fcf4fb867fe258f5660edc8208d78707a5d550e4cf93dbfe106d4fc8198e6d3",
 "status":"pass","first_divergence":null,
 "signature_summary":{"checked":0,"verified":0,"missing_key":0,"failed":0},
 "policy_summary":{"references":5,"missing_policy":0},
 "projection_summary":{"consistent":true,"replayed_events":5}}

$BIN audit replay --stream task:runbook-v2 --policy evidence/kernel_policy.json \
  < evidence/kernel_stream_v2.jsonl
# 同上，status=pass，退出码 0

$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json \
  < evidence/kernel_stream_v2.jsonl
{"consistent":true,"replay_head":"9fcf4fb8...e6d3",
 "snapshot_head":"9fcf4fb8...e6d3","stream":"task:runbook-v2"}
```

旧单事件夹具仍可验证：

```
$BIN audit verify --store evidence/v2_stream.jsonl          # pass
$BIN audit replay --stream task:t1 < evidence/v2_stream.jsonl   # pass
```

说明：从空状态重放事件流恢复到快照 head，二者一致。上一轮演练发现并修复了 `audit replay` 固定使用 `StreamVersion::ZERO` 导致版本 1 事件被误判 L1 违规的问题；本轮又修复了 `verify_jsonl` 逐行验证把多事件流第 2 条起误判 `VersionGap` 的问题（改为按 `stream_id` 分组整体验证）。

### 1.4 策略证据缺失 / 不匹配（绝不静默通过）

```
$BIN audit verify --store evidence/kernel_stream_v2.jsonl          # 缺 policy
# 退出码 1；status=missing_evidence（事件结构/哈希仍被校验）

$BIN audit verify --store evidence/kernel_stream_v2.jsonl \
  --policy <policy_ref 被篡改的副本>
# 退出码 1；status=fail；first_divergence.error_code=policy_ref_mismatch
```

Python 绑定同一份证据的结果：

```
with_policy  [('task:runbook-v2', 'pass', 5)]
no_policy    [('task:runbook-v2', 'missing_evidence')]
```

### 1.5 检查点验证

P0 轮已由示例重签检查点（见 §4.6），当前实际输出：

```
$BIN audit verify-checkpoint --checkpoint evidence/checkpoint.json \
  --keyring evidence/checkpoint_keyring.json
{"checkpoint_id":"runbook-drill-checkpoint",
 "computed_digest":"1d2f9e67c9943a0417f28db0fa5608d6c7fbcbb2dd6c540727da726d08a3a951",
 "declared_digest":"1d2f9e67c9943a0417f28db0fa5608d6c7fbcbb2dd6c540727da726d08a3a951",
 "missing_key":0,"status":"pass","verified":1,"witness_count":1}
```

退出码 0；省略 `--keyring` 时退出码 1 且 status=`missing_evidence`（`missing_public_key`），不会被当成通过。初版记录的无签名检查点输出（digest `6c26440c…8f68`）已被本轮真实签名版本取代。

### 1.6 权威写入拒绝与 journal 恢复演练

```
pytest -q tests/test_kernel_authority_cutover.py
```

实际输出：`8 passed`。覆盖：

1. `test_every_authoritative_write_has_kernel_receipt`：每笔权威写入都有 Rust receipt；
2. `test_journal_rebuilds_store_and_projection_from_empty(tmp_path)`：Rust store 提交写入 journal，新建空 store 重放后投影与事件数一致（5 事件），带 policy 的 `verify_jsonl_binding` 为 `pass`；
3. `test_authoritative_switch_closes_plain_python_registry(monkeypatch)`：`ADLRSI_KERNEL_AUTHORITATIVE=1` 时普通 `TaskRegistry` 与 `GovernedTaskRegistry` 均抛 `single_writer`，kernel-backed registry 仍可写；
4. `test_python_write_is_refused_without_kernel_commit`：没有 Rust commit 的 Python 写入被拒绝；
5. `test_kernel_rejection_leaves_projection_untouched`：内核以 `InvalidStructure` 拒绝时链长度与版本不变；
6. `test_rework_threshold_matches_python_oracle`：threshold=3 时 Python `GateKeeper` 与 Rust 都判 `circuit_breaker` / `ReworkThreshold`；
7. `test_governed_registry_commits_through_rust_without_python_audit_writes`：governed 写入不产生 Python gate-audit MESSAGE 旁路；
8. `test_commit_is_idempotent_for_retried_command`：相同 command_id + 相同 payload 重试返回 `idempotent_replay: true` 且不重复写入。

进程级复验（新进程直接设置环境变量，不依赖测试 monkeypatch）：

```
ADLRSI_KERNEL_AUTHORITATIVE=1 PYTHONPATH=<binding> python -c "..."
```

实际输出：

```
PLAIN_WRITE=BLOCKED [gate:single_writer] Python authoritative writes are closed; use kernel-backed registry
KERNEL_WRITE=OK receipts= 1
```

### 1.7 SQLite 持久化（本地实编译通过）

本机原无 C 编译器；通过 `pip install ziglang` 获得 `zig cc`，用代理把 `gcc`/`ar` 调用转发给 zig（过滤 MSVC 风格参数、禁用默认 UBSan 插桩），然后实际运行：

```
cargo +stable-x86_64-pc-windows-gnu test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml
```

实际输出：

```
test tests::snapshot_roundtrip ... ok
test tests::sqlite_detects_version_conflict ... ok
test tests::sqlite_append_is_idempotent_and_atomic ... ok
test result: ok. 3 passed; 0 failed
```

同 crate 的 `fmt --check` 与 `clippy --all-targets -- -D warnings` 亦通过。

### 1.8 PyO3 wheel 导入与 pytest

```
RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu python -m maturin build \
  --manifest-path crates/agentrsi-py/Cargo.toml -o /c/ars/wheels
FIDES/.venv/Scripts/python.exe -m pip install --no-index --no-deps --force-reinstall \
  C:/ars/wheels/agentrsi_py-0.1.0-cp38-abi3-win_amd64.whl
FIDES/.venv/Scripts/python.exe -c "import agentrsi_py as k; print(k.__file__, hasattr(k,'KernelSession'))"
cd FIDES && ./.venv/Scripts/python.exe -m pytest -q \
  --basetemp=<workspace>/agentrsi-core/evidence/_ptmp \
  tests/test_rust_kernel_binding.py tests/test_kernel_authority_cutover.py \
  tests/test_maat_governance.py tests/test_agents_task.py \
  tests/test_canonicalization.py tests/test_merkle.py tests/test_crdt_proofs.py
```

实际输出：

```
📦 Built wheel for abi3 Python ≥ 3.8 to C:/ars/wheels\agentrsi_py-0.1.0-cp38-abi3-win_amd64.whl
...\.venv\Lib\site-packages\agentrsi_py\__init__.py True
81 passed, 7 skipped in 1.31s
```

说明：本机沙箱拦截系统临时目录删除，pytest 默认 `tmp_path` 清理会触发 `safe-delete` 错误并截断汇总行；改用工作区内的 `--basetemp` 后得到上述完整结果（退出码 0）。CI 无此沙箱限制。

### 1.9 影子报告（差分门禁）

```
golden/shadow_report.py   # 需可用 agentrsi_py
{"decision_divergences": 0, "decisions": 5, "events": 116,
 "hash_divergences": 0, "lifecycle_divergences": 0,
 "lifecycle_scenarios": 7, "lifecycle_steps": 37, "zero_divergence": true}
```

## 2. 演练结论

- 并发、重复投递、OCC、失败追加不留半链、重放确定性、快照恢复：**通过**。
- 崩溃恢复（进程在追加中途终止后重启）：内存 store 的 `failed_append_leaves_no_partial_chain` 与 SQLite 持久化（幂等/原子追加、版本冲突、快照往返）覆盖等价路径；P0 轮进一步用 SQLite 触发器注入失败证明 events/commands/streams/audit/outbox/evidence/resource 全或无（§4.3），并验证重开数据库后收据/证据/事件可重放、journal-only 配置在启动时被拒绝（JSONL 现为导出/离线审计格式）。
- 回滚演练：按 `docs/RUNBOOKS.md` 的单写者约束执行影子/切换/回滚三阶段；当前未在生产环境执行真实切流，故不声称生产演练完成。

## 3. 待补证据（不伪造）

| 项目 | 状态 | 获取方式 |
|---|---|---|
| ~~SQLite crate 本地编译与恢复测试~~ | ✅ 已完成 | 见 1.7，3/3 通过 |
| ~~PyO3 wheel 构建与导入~~ | ✅ 已完成 | `maturin build` 产出 `agentrsi_py-0.1.0-cp38-abi3-win_amd64.whl`，FIDES venv 离线安装后导入成功；原 81 passed / 7 skipped，P0 轮加入 12 个对抗测试后 93 passed / 7 skipped（见 §4.2） |
| ~~多事件流审计与策略证据校验~~ | ✅ 已完成 | 见 1.3 / 1.4，`--policy` pass、缺 policy `missing_evidence`、篡改 policy `policy_ref_mismatch` |
| GitHub Actions 实跑 | 未执行（本机无远端 CI 运行证据） | 配置见 `.github/workflows/ci.yml`，命令与本文件一致 |
| 外部见证存档 / PostgreSQL 多实例故障切换 | 未实施（蓝图 R5 持续阶段） | 需独立部署演练 |

---

## 4. P0 契约 / 原子性 / 快照收尾演练（2026-12-20）

按 `docs/ADR-011-COMMAND-EVIDENCE-SEMANTICS.md` 执行 P0-00～P0-08：先冻结契约、先写对抗测试、再修实现，最后全量回归。以下均为本轮实际执行的命令与输出。

### 4.1 Rust 工作区全量（含 P0 套件）

```
cargo +stable-x86_64-pc-windows-gnu test --workspace --all-targets
```

实际输出汇总：**92 passed, 0 failed**。其中新增 P0 套件 26 个：

```
tests\p0_cli_fail_closed.rs        test result: ok. 5 passed; 0 failed
tests\p0_audit_fail_closed.rs      test result: ok. 9 passed; 0 failed
tests\p0_command_receipt.rs        test result: ok. 7 passed; 0 failed
tests\p0_governance_parity.rs      test result: ok. 5 passed; 0 failed
```

其余 66 个为原有 crate 单元/契约测试（attestation 4、audit 6、codec 5、conformance 15、crypto 4、engine 1、evolution 4、governance 10、projections 1、runtime 8、store 5、types 3）。`cargo fmt --all -- --check`、SQLite crate 的 `fmt --check` 与两边 `clippy --all-targets -- -D warnings` 均干净。

### 4.2 Python 套件（新构建 binding）

```
BP=C:/Users/allen/AppData/Local/Temp/agentrsi-binding-path   # golden/binding_path.py
PYTHONPATH="$BP" FIDES/.venv/Scripts/python.exe -m pytest \
  tests/test_rust_kernel_binding.py tests/test_kernel_authority_cutover.py \
  tests/test_kernel_adversarial.py \
  tests/test_maat_governance.py tests/test_agents_task.py \
  tests/test_canonicalization.py tests/test_merkle.py tests/test_crdt_proofs.py \
  -q --basetemp=.../agentrsi-core/evidence/_ptmp_final
```

实际输出：`93 passed, 7 skipped in 2.27s`（原 81 passed 不退，新增 `test_kernel_adversarial.py` 12 个）：

1. `test_snapshot_schema_and_policy_revision_are_enforced`：错误 schema_version / policy_revision → `InvalidContext`；缺 schema_version 字段被绑定拒绝；
2. `test_missing_snapshot_fails_closed_for_each_requirement`：DID actor 无快照 → `IdentityNotActive`，能力/父任务需求无快照分别拒绝；无需求系统角色仍 accepted；
3. `test_boolean_allowed_field_cannot_replace_snapshot_evidence`：伪造 `allowed:true` / decision / gate_env 不生效；
4. `test_snapshot_evidence_accepts_registered_actor_capability_and_parent`：负例全部按类型拒绝，接受路径回执带真实 `decision_hash` / `recorded_at`；
5. `test_shared_resource_claims_bind_to_store_version_and_head`：共享资源绑定 store 版本与 head，旧快照 `StaleDecisionContext`、旧引用/他人持有 `ResourceConflict`，取消后释放；
6. `test_sqlite_session_persists_receipt_events_evidence_and_replays`：SQLite 文件重开后收据/事件/决策证据可重放；重复命令返回原 `decision_hash` 与事件；不同 payload → `DuplicateCommandDifferentPayload`；拒绝命令持久化且 `head_json` 为 null；
7. `test_rejected_retry_stays_rejected_after_state_advances`：状态推进后重试被拒命令仍返回原拒绝与 decision hash；
8. `test_governed_registry_and_bare_session_agree_with_same_snapshot`：governed 预检 `GateViolationError` 与裸 session 同快照的 `UnknownCapability` 一致；接受路径两侧一致；
9. `test_governed_registry_snapshot_tracks_identity_parents_and_capabilities`：registry 自动快照跟踪 ACTIVE 身份、父任务、能力列表；
10. `test_production_configuration_requires_db_keyring_and_binding`：`ADLRSI_KERNEL_AUTHORITATIVE=1` 缺 DB / keyring / binding 启动即报错，齐全时 `keyring_len()==0`，journal 配置被拒；
11. `test_production_closes_plain_python_registries`：生产开关下普通 Python registry 拒绝写；
12. `test_session_keyring_file_must_load_and_journal_is_rejected`：keyring 文件必须可加载，`journal_path` 被拒。

### 4.3 SQLite 契约与原子性

```
cargo +stable-x86_64-pc-windows-gnu test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml
```

实际输出：**14 passed, 0 failed**（`src/lib.rs` 3 + `tests/p0_atomicity.rs` 7 + `tests/p0_store_contract.rs` 4）：

- `p0_store_contract`（AR-ST-01…04）：命令收据列完整、幂等重放与冲突、拒绝命令零事件且不建 stream/head、Outbox message_id 租户命名空间防跨租户冲突、资源锁状态往返；
- `p0_atomicity`（AR-TX-01…07）：对 streams / events / commands / decision_evidence / audit_records / outbox / resource_locks 逐表用 `BEFORE INSERT` 触发器注入失败，验证整事务回滚零残留；重开数据库持久化；两线程竞争 version 1 恰一胜一 `VersionConflict`；相同请求并发均成功且仅一份行；拒绝命令不创建 stream/head；Outbox 提交/发布幂等且重放不复活；审计 per-stream sequence 不回退且失败请求不消费序号；收据/证据/审计/Outbox/资源列一致。

### 4.4 门禁快照与治理一致性（Rust conformance）

- `p0_governance_parity`（AR-GOV-01…08）：统一 Create（仅创世 v1）、取消与关闭结果表、decide/fold/projection/独立审计四方一致、fold 失败中止提交、父任务 `task:` 前缀兼容；
- `p0_command_receipt`（AR-ID-01…07）：完整收据与幂等重放先于版本检查、拒绝重试返回原拒绝与原 decision_hash、不重复写事件/审计/Outbox、`execute_on_stream` 与 `KernelSession.commit` 共用语义；
- `p0_audit_fail_closed`（AR-AUD-01…09）：真实决策证据（非零哈希、真实 `recorded_at`、`record_hash` 针对实际字节、per-stream sequence 链）、版本化 keyring 按 signer+key_version、坏签名 fail、缺公钥/需签未签 missing_evidence、全通过才 pass、`hash_only` 显式 legacy。

### 4.5 CLI 正反例 smoke

```
$BIN audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json --mode hash_only
# 退出 0；status=pass, verified_range=[1,5], head_hash=9fcf4fb8…e6d3,
# signature_summary.unsigned=5, projection_summary.consistent=true
$BIN audit replay --stream task:runbook-v2 --policy evidence/kernel_policy.json --mode hash_only < evidence/kernel_stream_v2.jsonl
# 退出 0；status=pass
$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json < evidence/kernel_stream_v2.jsonl
# 退出 0；{"consistent":true,"replay_head":"9fcf4fb8…e6d3","snapshot_head":"9fcf4fb8…e6d3","stream":"task:runbook-v2"}
$BIN audit verify --store evidence/v2_stream.jsonl --mode hash_only
# 退出 0；status=pass
```

反例（均非零，不输出 pass）：

```
$BIN audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json
# 退出 1；error: audit did not pass: stream task:runbook-v2 status MissingEvidence（未签名在 full 模式 fail-closed）
$BIN audit verify --store evidence/kernel_stream_v2.jsonl --mode hash_only
# 退出 1（缺 policy）
空输入 / 畸形 JSONL 行：退出 1
```

### 4.6 检查点重签与跨平台摘要

```
cargo +stable-x86_64-pc-windows-gnu run -q -p agentrsi-evolution --example sign_runbook_checkpoint
{"checkpoint_id":"runbook-drill-checkpoint","digest":"1d2f9e67c9943a0417f28db0fa5608d6c7fbcbb2dd6c540727da726d08a3a951",
 "key_version":1,"witness":"did:key:runbook-witness"}
```

产物：`evidence/checkpoint.json`（含 `checkpoint_id`、`stream_heads`、`digest`、真实 Ed25519 `witness_signatures`）与 `evidence/checkpoint_keyring.json`（公开测试种子对应的公钥）。`verify-checkpoint` 带 keyring 为 `pass`/`verified:1`/退出 0；缺 keyring 为 `missing_evidence`/退出 1；错公钥、全零签名、篡改 digest 或 checkpoint_id 为 `fail`/退出 1（`p0_cli_fail_closed` 覆盖）。

```
python golden/shadow_report.py
{"decision_divergences": 0, "decisions": 5, "events": 116, "hash_divergences": 0,
 "lifecycle_divergences": 0, "lifecycle_scenarios": 7, "lifecycle_steps": 37, "zero_divergence": true}
python golden/canonical_digest.py
9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2   # 与 golden/cross_platform_digest.txt 一致
```

### 4.7 结论与未完成项

- 用户要求的第一阶段出口：P0 用例全部通过（Rust 26，含 CLI 5；SQLite 11；Python 12）；原有 64 Rust / 81 Python 基线不退（现为工作区 92 passed 与 Python 93 passed / 7 skipped）；影子差分 37 步零分叉；SQLite 套件纳入双平台 CI；CI 用当前 commit 新构建 binding。
- 仍未执行：GitHub Actions 云端实跑尚未观察（本地等价命令均已通过）；外部见证存档、PostgreSQL 多实例、供应链签名仍属 R5 持续项。

---

## 5. P0 独立边界验收复审（2026-12-20，晚于 §4）

独立对抗探针在 §4 全绿（92 Rust / 14 SQLite / 93 Python）之后仍复现 4 个契约缺口，故 §4.7 的「通过」仅代表原有套件通过，不代表独立边界验收通过。以下为本轮实际执行的复审结果（实际输出节选）。

### 5.1 租户隔离与命名空间（P0.1）

修复点：`EventStore` trait 与内存/SQLite 两后端全部改为 `(tenant, stream_id)` 键（SQLite `PRAGMA user_version` 1→2 迁移，旧表重建并保留原 tenant）；`AppendRequest.tenant` 非空且必须等于每条事件 `content.tenant`；拒绝审计 ID 改为 `audit-{tenant}-{command_id}`，SQLite `audit_records` 主键带 `tenant_id`。

```
cargo +stable-x86_64-pc-windows-gnu test -p agentrsi-conformance --test p0_tenant_isolation
# 3 passed; 0 failed   (AR-TEN-01..03: 跨租户 Claim 拒绝、同 command_id 独立拒绝收据/审计、存储层拒绝外租户 append/read)

cargo +stable-x86_64-pc-windows-gnu test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml --test p0_tenant_isolation
# 3 passed; 0 failed   (AR-TEN-04..06: SQLite 外租户 append VersionConflict{expected:1,actual:0}、同 command_id 独立拒绝审计、
#                       legacy v1 schema 打开自动迁移到 user_version=2 且事件/审计保留)
```

`crates/agentrsi-conformance/tests/p0_tenant_isolation.rs` 与 `crates/agentrsi-store-sqlite/tests/p0_tenant_isolation.rs` 均由本轮先写测试确认失败（3 FAIL / 2 FAIL）后修复通过；迁移用例为本轮新增。

### 5.2 CLI 聚合判定与真实 diff（P0.2）

混合输入（5 条合法事件后追加坏 JSONL）：

```
$BIN audit verify --store /tmp/mixed_verify.jsonl --policy evidence/kernel_policy.json --mode hash_only
{"stream_id":"","verified_range":[0,0],"event_count":0,"head_hash":"0000…","status":"unsupported","mode":"hash_only",
 "first_divergence":{"error_code":"malformed_jsonl","explanation":"line could not be decoded as EventEnvelope"},
 "evidence_gap":"malformed_jsonl_line",...}
exit=1
# stdout 中 "status":"pass" 出现次数: 0
```

`audit diff` 真实重放校验（交换前两条事件，末事件与 head 不变）：

```
$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json \
  --policy evidence/kernel_policy.json --mode hash_only < /tmp/swapped.jsonl
{"consistent":false,
 "first_divergence":{"audit_error_code":"version","error_code":"stream_verification_failed",
   "explanation":"L1 structure violation","event_id":"evt-1992f038d6cd-1","stream_version":1,
   "expected_state":"v3","actual_state":"v1",...},
 "replay_head":"9fcf4fb8…e6d3","snapshot_head":"9fcf4fb8…e6d3","stream":"task:runbook-v2",
 "verification":{"audit_status":"fail","event_count":5,"mode":"hash_only","projection_consistent":false}}
exit=1
```

正例（同一命令参数，原始流）：`{"consistent":true,"verification":{"audit_status":"pass","event_count":5,"mode":"hash_only","projection_consistent":true},...}`，`exit=0`。不带 `--policy/--mode` 的旧调用现按 full 模式要求策略与签名，返回 `consistent:false`、`first_divergence.evidence_gap=missing_policy`、`exit=1`（fail-closed）。中段篡改哈希（保持末哈希不变）同样失败，见 `cli_diff_really_verifies_order_chain_hash_and_semantics`。

### 5.3 旧绑定拒绝与全量回归（P0.3）

```
PYTHONPATH=<binding> FIDES/.venv/Scripts/python.exe -m pytest -q \
  tests/test_rust_kernel_binding.py tests/test_kernel_authority_cutover.py \
  tests/test_kernel_adversarial.py tests/test_maat_governance.py \
  tests/test_agents_task.py tests/test_canonicalization.py tests/test_merkle.py tests/test_crdt_proofs.py
# 95 passed, 7 skipped in 3.90s
```

新增 Python 用例：`test_cross_tenant_streams_and_rejection_audits_are_isolated`（修复前 FAIL）、`test_stale_binding_without_contract_version_is_refused`（`KERNEL_CONTRACT_VERSION` 缺失/不匹配即 `RuntimeError: incompatible agentrsi_py binding`）。

全量门禁复跑实际结果：

| 门禁 | 实际结果 |
|---|---|
| `cargo test --workspace --all-targets` | **97 passed, 0 failed**（P0 套件 31：audit 9 + receipt 7 + parity 5 + tenant 3 + CLI 7） |
| SQLite crate 全量 | **17 passed, 0 failed**（3 baseline + 4 contract + 7 atomicity + 3 tenant/migration） |
| Python 8 文件套件（新构建 binding） | **95 passed, 7 skipped** |
| `cargo fmt --all -- --check` + SQLite `fmt --check` | clean（`fmt --all` 后确认） |
| `cargo clippy --workspace --all-targets -- -D warnings` + SQLite 同参数 | clean |
| `golden/shadow_report.py` | `decision_divergences: 0`, `hash_divergences: 0`, `lifecycle_divergences: 0`, `zero_divergence: true`（5 decisions / 116 events / 7 scenarios / 37 steps） |
| `golden/canonical_digest.py` | `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2`，与基线一致 |

### 5.4 结论

- 独立边界探针 4/4 已关闭：跨租户流隔离、跨租户拒绝审计 ID、CLI 混合输入提前打印 pass、`audit diff` 非真实校验。对应回归测试已固化在内存 / SQLite / CLI / Python 四层。
- 区分记录：**原有测试通过** = §4（92 / 14 / 93）；**独立边界验收通过** = 本节（97 / 17 / 95）。两者不可互相替代。
- 云端 CI：push `0e63c33` 触发 run `50605651779`，`test (ubuntu-latest)`、`test (windows-latest)`、`corpus-reproducibility` 三个任务最终状态均为 `success`（查询 GitHub Actions API 实得）；FIDES 侧 push `f537767` 的 `Compliance Ready Check` 为 success。
- 仍未进入 P1：可信快照来源与生产签名闭环（当前新提交 V2 事件仍 `signatures: []`，full 模式只能 `missing_evidence`）、审计覆盖与故障读取语义、PostgreSQL 多实例/外部见证/供应链签名。

---

## 6. P1 闭环：签名证据 / 快照 provenance / 读取故障语义 / 审计覆盖（2026-12-20）

本轮针对 §5.4 列出的 P1 前两项实施（P1.1 签名闭环与独立快照 provenance、P1.2 读取故障语义与审计覆盖）；先写失败回归测试再修实现，最后全量复跑。PostgreSQL 多实例、外部见证存档、供应链签名仍属未实施项。

### 6.1 门禁实跑（Windows 本地，2026-12-20）

| 门禁 | 实际输出 |
|---|---|
| `cargo test --workspace --all-targets` | **105 passed, 0 failed**（新增 P1 8：`p1_signed_evidence` 4 + `p1_audit_coverage` 2 + `p1_cli_signed_evidence` 2；P0 31 与原有 66 不退） |
| `cargo test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml --all-targets` | **19 passed, 0 failed**（新增 `p1_fault_semantics` 2：损坏行字节 / 缺表读取必须报错） |
| FIDES pytest（8 文件，新构建 binding） | **98 passed, 7 skipped in 2.04s**（新增 3 个 P1 用例；原有 95 不退） |
| `cargo fmt --all -- --check` + SQLite `fmt --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` + SQLite 同参数 | clean（修复 `p1_audit_coverage` 一处 `cloned_ref_to_slice_refs`） |
| `golden/shadow_report.py` | `{"decision_divergences": 0, "decisions": 5, "events": 116, "hash_divergences": 0, "lifecycle_divergences": 0, "lifecycle_scenarios": 7, "lifecycle_steps": 37, "zero_divergence": true}` |
| `golden/canonical_digest.py` | `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2`（与 `golden/cross_platform_digest.txt` 一致） |

P1 新测试覆盖：
- `p1_signed_evidence`：AR-SIG-01 运行时提交自动签名且 full 审计 5 verified / 错 key 注册 `signature_invalid` / 无 signer 提交 `missing_evidence`；AR-SIG-02 key 轮换按 `(signer, key_version)` 验历史（v1→key1、v2→key2，缺任一旧/新 key 时 `missing_evidence` 且计数准确）；AR-SIG-03 签名密钥输入校验；AR-SIG-04 快照 provenance 绑定 stream/version/head、域分离（checkpoint 域签名不能验快照）、长度前缀消歧、篡改签名字节失败；
- `p1_audit_coverage`：AR-RES-01 共享资源占用/释放事件顺序（`resource.claimed` 先于 `task.claimed`、`resource.released` 先于 `task.closed`）、资源状态 version/head 推进与 full 审计 5 verified；AR-RES-02 未知 schema 版本（`SchemaVersion(3)`）在 full/hash_only 均为 `unsupported` / `unsupported_schema_version`；
- `p1_fault_semantics`（SQLite）：损坏 `audit_records.record_bytes` / `outbox.payload_bytes` 为 `Err` 而非空；DROP `commands` / `decision_evidence` / `audit_records` / `outbox` 表后读方法均为 `Err`，不返回 `Ok(None)` 或空集合；
- `p1_cli_signed_evidence`：full 模式带 keyring 的 verify/replay/diff 正例；无 keyring 反例；9 种快照/模式反例（无 provenance、错 stream、错 version、篡改签名、未注册 key_version、错 head、缺元数据、hash_only 元数据不匹配、hash_only 旧式仅 head_hash 正例）；
- FIDES：`test_p1_signed_commits_full_verify_and_keyring_binding`、`test_p1_production_gate_requires_signing_and_refuses_hash_only`、`test_p1_sqlite_read_faults_raise_in_python`。

### 6.2 CLI 正反例（实际输出）

```
$BIN audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json --keyring evidence/kernel_keyring.json
# 退出 0；"status":"pass","mode":"full","verified_range":[1,5],
# signature_summary":{"checked":5,"verified":5,"missing_key":0,"failed":0,"unsigned":0},
# projection_summary.consistent=true

$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json \
  --policy evidence/kernel_policy.json --keyring evidence/kernel_keyring.json < evidence/kernel_stream_v2.jsonl
# 退出 0；{"consistent":true,"replay_version":5,"snapshot_authentic":true,
# "snapshot_provenance":"verified","snapshot_version":5,"verification":{"audit_status":"pass",...}}

$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json \
  --policy evidence/kernel_policy.json --mode hash_only < evidence/kernel_stream_v2.jsonl
# 退出 0；"consistent":true,"snapshot_authentic":false,"snapshot_provenance":"not_verified_hash_only"

$BIN audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json   # 无 keyring
# 退出 1；"status":"missing_evidence","evidence_gap":"missing_public_key:did:key:runbook-writer@v1"

$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json \
  --policy evidence/kernel_policy.json < evidence/kernel_stream_v2.jsonl               # 无 keyring
# 退出 1；"consistent":false,"snapshot_authentic":false,"snapshot_provenance":"missing_key",
# first_divergence.error_code="stream_verification_failed", evidence_gap="missing_public_key:did:key:runbook-writer@v1"
```

### 6.3 证据重生成（统一 LF，逐字节可复现）

```
PYTHONPATH="$BP" FIDES/.venv/Scripts/python.exe golden/generate_kernel_evidence.py
# {"events": 5, "head_hash": "9fcf4fb867fe258f5660edc8208d78707a5d550e4cf93dbfe106d4fc8198e6d3",
#  "policy_content_hash": "706598635b13021529a93f4aa8515fa32c49ebdb5666e5f276141d15bdd7c07d", "stream": "task:runbook-v2"}

cargo run -q -p agentrsi-evolution --example sign_runbook_snapshot
# {"head_hash":"9fcf4fb8…e6d3","snapshot_key_version":1,"snapshot_signer":"did:key:runbook-snapshot",
#  "stream_id":"task:runbook-v2","stream_version":5,"writer_key_version":1,"writer_signer":"did:key:runbook-writer"}

cargo run -q -p agentrsi-evolution --example sign_runbook_checkpoint
# {"checkpoint_id":"runbook-drill-checkpoint","digest":"1d2f9e67…a951","key_version":1,"witness":"did:key:runbook-witness"}
```

产物：`kernel_stream_v2.jsonl` 5 条事件均含 `signatures`（`did:key:runbook-writer@1`）；`kernel_snapshot.json` 含 `provenance`（`did:key:runbook-snapshot@1` 对 `(task:runbook-v2, 5, head_hash)` 的签名）；`kernel_keyring.json` 注册两把测试公钥。`kernel_stream_v2.jsonl` / `kernel_snapshot.json` / `kernel_keyring.json` / `kernel_policy.json` 统一 LF；生成脚本显式 `newline="\n"`，Rust 写入使用 `\n`，重生成后与提交内容一致（CI 以 `git diff --exit-code` 断言）。`kernel_policy.json` 本轮仅换行由 CRLF 统一为 LF，内容未变（`policy_content_hash` 相同）。

### 6.4 结论与未完成项

- P1.1 签名闭环：事件签名、key 轮换、快照 provenance 与 `audit diff` 强制校验、生产签名门禁全部完成并有正反例；契约版本 `adr-011-p1-signed-evidence-v3`。
- P1.2 审计覆盖与故障读取语义：资源事件写入审计链、未知 schema 显式 `unsupported`、存储读故障不再被吞。
- 本轮本地全量：**105 Rust / 19 SQLite / 98 Python（7 skipped）**，shadow 零分歧，digest 不变；与此前 P0 记录（97 / 17 / 95）保持区分。
- 仍未实施（不在本轮声明已关闭）：PostgreSQL 多实例与行级权限、外部见证/透明度存档服务、供应链签名与 SBOM。
- 云端 CI（实际查询 GitHub Actions API）：
  - core push `1e11941` → run `50609619473`。attempt 1 的 `test (ubuntu-latest)` 在 pytest 步骤失败（14 failed）：workflow 在 FIDES P1 提交推送前 checkout 了旧 FIDES（`EXPECTED_KERNEL_CONTRACT_VERSION = adr-011-tenant-scoped-v2`），而新构建 binding 为 `adr-011-p1-signed-evidence-v3`；同时旧测试对资源事件版本的期望也不同。FIDES push `d87c7fc` 后 `rerun`（attempt 2）：三个任务全部 `success` —— `corpus-reproducibility`、`test (ubuntu-latest)`、`test (windows-latest)`（双平台均跑通 P0/P1 套件、签名证据重生成 + `git diff --exit-code`、full/hash_only CLI smoke）。
  - FIDES push `d87c7fc` + 格式化修复 `6a3ee42`：Compliance Ready Check success，test-fast（3.10/3.11/3.12/3.13）、test-slow、benchmark 均 success；本地 `ruff check` / `ruff format --check` clean。FIDES `CI` 工作流的 `lint` 任务仍失败于 15 个既有 mypy 错误（`agents/bus.py`、`agents/runtime.py`、`kernel_authority.py` 的 `no-any-return` / mixin 属性等基线类型问题，本轮未修复），不将其记为绿色。

## 7. P1.3 外部透明归档：追加式检查点日志与 Merkle 证明（2026-12-20）

### 7.1 门禁实跑（Windows 本地，2026-12-20）

```bash
# 格式与静态检查（workspace；SQLite crate 本轮未改动但仍在 CI 复跑）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# workspace 全量（含 P0/P1/P1.3 套件与新增 agentrsi-transparency 单元测试）
cargo test --workspace --all-targets
# 123 passed, 0 failed
#   p1_transparency_archive (conformance): 3 passed
#   p1_cli_transparency (CLI): 3 passed
#   agentrsi-transparency unit: 12 passed
#   （其余 105 为 P0/P1 既有套件，无回归）

# SQLite crate 全量（未改动，复跑确认）
cargo test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml
# 19 passed, 0 failed

# Python 8 文件（新构建 binding；契约版本仍为 adr-011-p1-signed-evidence-v3）
# 98 passed, 7 skipped

# 影子差分与规范摘要
python golden/shadow_report.py
# {"decision_divergences":0,"hash_divergences":0,"lifecycle_divergences":0,"events":116,
#  "decisions":5,"lifecycle_scenarios":7,"lifecycle_steps":37,"zero_divergence":true}
python golden/canonical_digest.py
# 9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2（与基线一致）
```

### 7.2 证据重生成（透明归档确定性）

```bash
cargo run -q -p agentrsi-transparency --example build_runbook_archive
# {"checkpoint_id":"runbook-drill-checkpoint",
#  "entry_hash":"6e4a3a2c1c2e8f76d85033d789e3f2277053b40e6b8a393199f924b4d4762558",
#  "log_id":"did:key:runbook-transparency-log",
#  "root_hash":"5ad84d3a76a81c58267befd9e302c425844f49ef95aef9e084f0e58146f8cf9e",
#  "tree_size":1}
```

产物 `evidence/transparency_archive.json`（LF）：条目 0 `prev_entry_hash=00…00`、`checkpoint_digest=1d2f9e67…a951`、见证签名来自 `evidence/checkpoint.json`（`did:key:runbook-witness@1`），`tree_head` 由固定演练种子 `0x42*32` 在 `TRANSPARENCY_TREE_HEAD_DOMAIN_V2` 域签名的 Merkle 根 `5ad84d3a…cf9e`；重生成后与提交内容逐字节一致（CI 以 `git diff --exit-code` 校验）。

### 7.3 CLI 正反例（实际输出）

```bash
$BIN audit verify-archive --archive evidence/transparency_archive.json \
  --keyring evidence/checkpoint_keyring.json --checkpoint evidence/checkpoint.json
# 退出 0；"status":"pass","entries_verified":1,"entry_witness_signatures_verified":1,
# "tree_head_witness_signatures_verified":1,"tree_head_distinct_witnesses":1,
# "checkpoint_inclusion":{"included":true,"verified":true,"entry_index":0,
#  "checkpoint_digest":"1d2f9e67…a951","tree_size":1,"proof":[]}

$BIN audit verify-archive --archive evidence/transparency_archive.json \
  --keyring evidence/checkpoint_keyring.json --min-witnesses 2
# 退出 1；"status":"missing_evidence","first_divergence":{"error_code":"insufficient_entry_witnesses",
# "required":2,"verified_distinct":1}

$BIN audit verify-archive --archive evidence/transparency_archive.json
# 退出 1；"status":"missing_evidence","first_divergence":{"error_code":"missing_public_key",
# "scope":"entry","signer":"did:key:runbook-witness","key_version":1}
```

CLI 套件 `p1_cli_transparency`（3 个测试）与 conformance 套件 `p1_transparency_archive`（3 个测试）另外覆盖：多条目归档（3 条目 × 2 见证）法定人数 2 通过、`--checkpoint` 条目 1 的 Merkle 包含证明（proof 非空）、`--prior-tree-head` 大小 2→3 的追加一致性证明（proof 非空）；部分 keyring（2 见证仅 1 把公钥）→ `missing_evidence`；篡改树头根 → `fail tree_head_root_mismatch`；伪造树头签名 → `fail tree_head_signature_invalid`；重写条目链/摘要/索引 → `fail entry_prev_hash_mismatch` / `entry_checkpoint_digest_mismatch` / `entry_index_mismatch`；归档中不存在的检查点 → `fail checkpoint_not_in_archive`；树头回滚（prior size 4 > 3）→ `fail tree_head_rollback`；同大小不同根 → `fail tree_head_equivocation`；伪造前缀根 → `fail consistency_invalid`；未签名 prior 树头 → `missing_evidence missing_prior_tree_head_witnesses`；未知 schema → `unsupported unsupported_archive_schema`；缺 `--archive`/畸形归档 JSON 退出非零且 stdout 无 `pass`。

单元测试另外对 Merkle 证明做穷举：包含性对 `n=1..24` 全部索引（错误索引/错误叶/错误根/篡改或截断 proof 均拒绝），一致性对 `1 ≤ m ≤ n ≤ 20` 全部组合（错误根、截断/加长 proof、取错旧大小、回滚均拒绝），并覆盖 2 的幂与右边界形状；树头签名域与检查点域可区分（检查点域签名不能通过树头验签）。

### 7.4 结论与未完成项

- P1.3 外部透明归档：追加式检查点日志、条目哈希链、域分离 Merkle 树、树头见证签名、包含性与一致性证明、`audit verify-archive` 的 `pass` / `fail` / `missing_evidence` / `unsupported` 语义全部落地并有正反例；文档 `docs/ADR-013-TRANSPARENCY-ARCHIVE.md`。
- 本轮本地全量：**123 Rust / 19 SQLite / 98 Python（7 skipped）**，shadow 零分歧，digest 不变；与 P0（97 / 17 / 95）、P1.1/P1.2（105 / 19 / 98）记录分别区分。
- 仍未实施（不在本轮声明已关闭）：PostgreSQL 多实例与行级权限、供应链签名与 SBOM；独立见证密钥托管、异地镜像/见证间 gossip 与见证轮换策略属运维控制，演练归档使用公开测试种子。
- 云端 CI（实际查询 GitHub Actions API）：core push `b1c4630` → run `50627954094`，三个任务 `corpus-reproducibility`、`test (ubuntu-latest)`、`test (windows-latest)` 全部 `success`（attempt 1，无重跑）；双平台均执行 P1.3 套件、透明归档证据重生成零 diff 与 `audit verify-archive` 正反例 smoke。

## 8. R5：PostgreSQL 多实例/RLS 与供应链签名/SBOM（2026-12-21）

### 8.1 本地门禁实跑（Windows，2026-12-21）

```bash
# 格式与静态检查（三处独立 manifest）
cargo fmt --all -- --check
cargo fmt --manifest-path crates/agentrsi-store-sqlite/Cargo.toml -- --check
cargo fmt --manifest-path crates/agentrsi-store-postgres/Cargo.toml -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path crates/agentrsi-store-sqlite/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path crates/agentrsi-store-postgres/Cargo.toml --all-targets -- -D warnings

# 全量测试
cargo test --workspace --all-targets
# 126 passed, 0 failed（新增 release_manifest 3 个：ar_sc_01_*）
cargo test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml
# 19 passed, 0 failed（rusqlite 0.41.1 / libsqlite3-sys 0.39.1 / SQLite 3.54.1）
AGENTRSI_POSTGRES_TEST_URL='postgresql://postgres@127.0.0.1:55432/postgres' \
  cargo test --manifest-path crates/agentrsi-store-postgres/Cargo.toml
# 15 passed, 0 failed
#   pg_store_contract 4 / pg_atomicity 4 / pg_rls 4 / pg_faults 3
# 本地 PostgreSQL 16.2 由解压的 pgserver 二进制直接 pg_ctl 启动（127.0.0.1:55432）

# Python（当前 commit 重新构建 binding；pyo3 0.29.3 / abi3-py39）
cargo build -p agentrsi-py
PYTHONPATH=$(python golden/binding_path.py) python -m pytest -q FIDES/tests/<8 files>
# 98 passed, 7 skipped
PYTHONPATH=$(python golden/binding_path.py) python golden/shadow_report.py
# {"decision_divergences":0,"decisions":5,"events":116,"hash_divergences":0,
#  "lifecycle_divergences":0,"lifecycle_scenarios":7,"lifecycle_steps":37,
#  "zero_divergence":true}
PYTHONPATH=$(python golden/binding_path.py) python golden/canonical_digest.py
# 9608943e7eddb25292829af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2（与基线一致）
```

证据重生成（kernel stream / snapshot / checkpoint / transparency archive）后 `git diff --exit-code` 为零 diff，透明归档 root 仍为 `5ad84d3a…cf9e`。

### 8.2 PostgreSQL 多实例与 RLS（ADR-014）

- 新 crate `crates/agentrsi-store-postgres`（独立 workspace，`#![forbid(unsafe_code)]`，同步 `postgres` 客户端 `NoTls`）：schema v2 由 `install_schema(&mut Client)` 显式幂等安装（advisory 锁 + 建表 + RLS + `agentrsi_app` 角色 + 最小授权）；`connect`/`from_client` 只校验版本，缺表/缺版本行/未知版本返回 `PostgresStoreError::Schema`。
- 租户隔离双层：6 张租户表启用并强制 RLS，策略以 `current_setting('agentrsi.tenant', true)` 为条件（未设置/空值 fail-closed），提交时以事务本地设置注入租户；`agentrsi_app` 为 `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`；SQL 谓词同时显式带 `tenant_id`，故 owner/superuser 连接绕过 RLS 时 Rust 层与 SQL 层仍隔离；`audit_records_for(&TenantId)` 仅返回该租户记录，全局 `audit_records()` 在 app 角色下按 RLS 返回空。
- 多实例原子性：`append` 单事务内 `set_config` 租户 → 取 `pg_advisory_xact_lock`（stream key = SHA-256 域分离长度前缀 `("stream", tenant, stream_id)`）→ 按 key 排序取资源锁；幂等 receipt 查找先于版本校验；`VersionConflict{expected,actual}`、`DuplicateCommandDifferentPayload`、`UnsupportedSchema`、`InvalidChain`、`Conflict`、`StorageUnavailable` 与 SQLite 契约一致；`task.created` 仅 v1、链 linkage/hash、outbox 规范化比对、资源版本单调、每流审计序号/哈希链全部校验。
- 故障与回滚：`pg_tx_01` 对 7 张表逐一注入失败（PL/pgSQL 触发器），每次全表计数为 0，随后正常提交并幂等重放；`pg_tx_03` 失败提交不消耗审计序号，下一条 `sequence=1` 且 `previous_hash` 等于前条 `record_hash`；`pg_fault_01/02/03` 覆盖 schema 拒绝、损坏行报 `InvalidChain`/`Other`、缺表报 `StorageUnavailable`，均不伪装为空/None。
- 修复记录：并发测试库同时安装 schema 时集群级 `CREATE ROLE agentrsi_app` 竞态（`E23505`）→ DO 块捕获 `duplicate_object OR unique_violation`；`audit_records_for` 在 owner 连接下因 RLS 被绕过泄漏其他租户审计 → 查询增加显式 `WHERE tenant_id = $1`；`pg_tx_03` 两条流复用同一命令 ID 导致 `DuplicateCommandDifferentPayload` → 使用独立命令 ID；`pg_st_02` 不再对 V1 schema 内容重算 V2 哈希（按 SQLite 用例在校验前直接拒绝）。
- 依赖公告修复（升级后重新编译并复跑全部 15 个 PG 测试通过）：`postgres 0.19.9 → 0.19.15`、`tokio-postgres 0.7.12 → 0.7.19`、`postgres-protocol 0.6.8 → 0.6.13`（RUSTSEC-2026-0178 短行 panic、RUSTSEC-2026-0179 SCRAM 无界迭代、RUSTSEC-2026-0180 hstore 解码 panic）；此前为绕开本机 Windows GNU dlltool 而做的临时降级已取消，asshim 包装的 `as.exe` 仍可正常编译 `windows-sys 0.61.2`/`getrandom 0.4.4`。
- CI：`.github/workflows/ci.yml` 新增 `postgres-store` job（`postgres:16` service、trust 认证、`pg_isready` 健康检查、`AGENTRSI_POSTGRES_TEST_URL=postgresql://postgres@localhost:5432/postgres`）；`test` 矩阵同时检查 PostgreSQL 独立 manifest 的 `fmt --check` 与 `clippy -D warnings`。

### 8.3 供应链签名与 SBOM（ADR-015）

- **SBOM**：`python golden/generate_sbom.py` → `evidence/sbom.cdx.json`（CycloneDX 1.5，160 组件 = 17 本地 + 143 registry，282 条 lock 记录，三份 lockfile 摘要写入 metadata；每 registry 组件含 SHA-256，来源仅允许 crates.io；跨 lockfile 同包不同校验和立即失败）。`--check` 通过且重复生成字节一致（`sbom_sha256=f23c8b26…45e7`）。
- **依赖策略**：`deny.toml` 允许 12 个宽松许可证；`cargo deny --manifest-path <m> check licenses bans sources advisories` 在三份 manifest 上（cargo-deny 0.22.3，本地 advisory-db 缓存）全部输出 `advisories ok, bans ok, licenses ok, sources ok`。`golden/check_licenses.py` 离线复算 180 个唯一包的 SPDX 表达式，全部满足允许列表。
- **公告扫描发现与修复**：首轮扫描命中 4 组漏洞公告，全部处理而非静默：
  - `pyo3 0.22.6` → `0.29.3`（RUSTSEC-2025-0020、RUSTSEC-2026-0177）；binding 代码零修改，`abi3-py38` → `abi3-py39`；FIDES 98 passed/7 skipped 复验通过。
  - `rusqlite 0.32.1` → `0.41.1`、`libsqlite3-sys 0.30.1 → 0.39.1`（RUSTSEC-2026-0459 / CVE-2026-119375，bundled SQLite 3.54.1）；SQLite 19 passed 复验通过。
  - `postgres` 链条升级修复 RUSTSEC-2026-0178/0179/0180（见 8.2）。
  - `curve25519-dalek 4.1.3` RUSTSEC-2026-0620（AVX-512 后端数值缺陷）无修复版本 → `deny.toml` 显式 ignore 并写明理由（仅 nightly AVX-512 构建受影响；本项目 stable 构建）。
  - 附带：`wildcards` 检查发现本地 path 依赖未带版本 → 三份 manifest 补 `version = "0.1.0"`；MSRV 1.78 → 1.89（并修复由此启用的 4 处 clippy lint：`is_multiple_of`、`is_none_or`、类型别名）。
- **发布清单签名**：`agentrsi-crypto::release_manifest` 在域 `AgentRSI/release-manifest/v1\0` 下对原始清单字节签名；`cargo build -p agentrsi-crypto --example release_manifest` + `python golden/supply_chain_drill.py` 复跑输出：
  - `verify` 有效清单 → `{"status":"pass","key_id":"release-drill","manifest_sha256":"818affc0…5590"}`，退出 0；
  - 篡改清单 → `fail`，`first_divergence.detail = manifest sha256 mismatch: declared 818affc0… actual …`；
  - 未注册 key id → `missing_evidence`，`detail = release key 'release-unregistered' is not registered in the keyring`；
  - 翻转签名字节 → `fail`，`detail = signature invalid: invalid signature encoding: verification failed`。
  - 演练公钥 `6d44f939…4dac`（`evidence/release_manifest_keyring.json`），清单 pin 住当前 SBOM 摘要 `f23c8b26…45e7`；二次运行 `release_manifest_drill.sig.json` SHA-256 完全一致（Ed25519 确定性）。
- **发布流水线**：新增 `.github/workflows/release.yml`（`v*` tag 触发；按 OS 构建、校验 SBOM、`SHA256SUMS`、`golden/build_release_manifest.py` 生成清单、`RELEASE_SIGNING_KEY_HEX` 签名与自验、缺失 secret 失败关闭、`actions/attest-build-provenance@v2` 构建来源证明、`gh release create` 发布全部产物）。

### 8.4 结论与未完成项

- 本地全量：**126 Rust / 19 SQLite / 15 PostgreSQL / 98 Python（7 skipped）** 通过，0 failed；shadow 零分歧；digest 与基线一致；证据确定性零 diff；SBOM/许可证/cargo-deny/签名演练全部通过。
- 仍未关闭（不声明已完成）：PostgreSQL 生产运维项（`agentrsi_app` 凭证配置与轮换、禁止 superuser/owner 连接、单主/热备切换演练、TLS 终止、SQLite→PostgreSQL 数据迁移）；发布密钥 HSM 托管与轮换、`release.yml` 首次真实 tag 执行、PyO3 wheel 与 OS 包纳入 SBOM/发布清单、GitHub OIDC 证明的独立性；`RUSTSEC-2026-0620` 待上游修复；透明归档见证密钥托管/异地镜像/gossip/轮换仍属运维项。
- 云端 CI（实际查询 GitHub Actions API）：core push `e029521` → run `50642087173`（`agentrsi-core CI`，2026-12-20T15:11:25Z），5 个 job 全部 `success`：`test (ubuntu-latest)`、`test (windows-latest)`、`corpus-reproducibility`、`postgres-store`、`supply-chain`（含三份 manifest 的 cargo-deny、SBOM `--check`、许可证门禁与供应链签名演练）。FIDES 侧 `0aedb12` → run `50636116716`（`CI`）与 `50636116625`（`Compliance Ready Check`）均为 `success`。本节文档更新提交由后续 CI run 复验。
