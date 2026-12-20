# 故障恢复演练记录

初版：2026-12-19；对抗性审查更新：2026-12-20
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

```
$BIN audit verify-checkpoint --checkpoint evidence/checkpoint.json
{"computed_digest":"6c26440c78986c690129afe37d0cd6d387d08e37f204be2c038e749a59568f68",
 "declared_digest":"6c26440c78986c690129afe37d0cd6d387d08e37f204be2c038e749a59568f68",
 "status":"pass","witness_count":1}
```

退出码 0。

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
- 崩溃恢复（进程在追加中途终止后重启）：内存 store 的 `failed_append_leaves_no_partial_chain` 与 SQLite 持久化（幂等/原子追加、版本冲突、快照往返）覆盖等价路径；`KernelSession` 的 JSONL journal 提供尾部撕裂容忍与空 store 重放（cutover 测试 2）。
- 回滚演练：按 `docs/RUNBOOKS.md` 的单写者约束执行影子/切换/回滚三阶段；当前未在生产环境执行真实切流，故不声称生产演练完成。

## 3. 待补证据（不伪造）

| 项目 | 状态 | 获取方式 |
|---|---|---|
| ~~SQLite crate 本地编译与恢复测试~~ | ✅ 已完成 | 见 1.7，3/3 通过 |
| ~~PyO3 wheel 构建与导入~~ | ✅ 已完成 | `maturin build` 产出 `agentrsi_py-0.1.0-cp38-abi3-win_amd64.whl`，FIDES venv 离线安装后导入成功；81 passed / 7 skipped |
| ~~多事件流审计与策略证据校验~~ | ✅ 已完成 | 见 1.3 / 1.4，`--policy` pass、缺 policy `missing_evidence`、篡改 policy `policy_ref_mismatch` |
| GitHub Actions 实跑 | 未执行（本机无远端 CI 运行证据） | 配置见 `.github/workflows/ci.yml`，命令与本文件一致 |
| 外部见证存档 / PostgreSQL 多实例故障切换 | 未实施（蓝图 R5 持续阶段） | 需独立部署演练 |
