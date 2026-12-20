# AgentRSI Authoritative Rust Kernel

按 `AgentRSI_Rust_Kernel_Rewrite_Blueprint.md` 重建的权威内核：**Rust 决定发生了什么、是否允许、如何重放与验证**；Python 继续承担 LLM、实验与外部能力。

## 范围与状态

| 蓝图阶段 | 状态 | 证据 |
|---|---|---|
| R0 规范冻结与基线导出 | ✅ | ADR-001~012；`golden/corpus.jsonl`（116 条、8 场景、Python 权威导出）；`schemas/FORMAL-MAPPING.md` |
| R1 类型 / Codec / 只读审计 | ✅ | CanonicalV1Legacy + V2、输入限制、SHA-256/Ed25519/Merkle、`verify_jsonl`、全 CLI 子命令 |
| R2 任务与治理纯内核 | ✅ | 状态机、七门禁、返工计数、资源流、Anchor、Scorecard 支配、CRDT、独立语义验证器、PyO3 binding |
| R3 持久化 / Runtime / Python 切换接口 | ✅ | 内存 + SQLite store、快照、Saga、Outbox 幂等、限流、服务门面、PyO3 binding（含 `KernelSession` 权威提交/幂等收据/JSONL journal 重放）；权威写入已切至 Rust（`kernel_authority.py`，fail-closed，无 Python fallback），影子报告零分叉（5 决策 + 116 事件 + 7 生命周期场景 37 步） |
| R4 演化与执行证明 | ✅ | commit–reveal、扩展审批域、EXECUTE/ATTEST/CHALLENGE、TransparencyCheckpoint 摘要、独立语义验证 |
| R5 扩展与生产化基础 | ✅* | 威胁模型评审、审计/升级/回滚手册、故障恢复演练、多租户配额与服务接口已交付；SQLite store 本地编译并通过 3 项测试（幂等/原子追加、版本冲突、快照往返）；*PostgreSQL 多实例与供应链签名发布属蓝图持续阶段 |

## Crate 结构

```
types → codec → engine → governance / evolution / attestation
              ↑
store traits ← store-sqlite
      ↑
   runtime (saga, quota, service)
      ↑
audit / cli / py / conformance
```

- `agentrsi-types`：新类型、定点数、命令/事件/决策/审计/Outbox 类型
- `agentrsi-codec`：CanonicalV1Legacy（复现 Python `json.dumps(sort_keys=True)`）、CanonicalV2、输入限制
- `agentrsi-crypto`：SHA-256、Ed25519 域分离签名、Merkle（奇数叶复制与 Python 一致）
- `agentrsi-engine`：`decide` / `fold` / `replay` 纯函数，无 IO、无 unsafe、无时钟
- `agentrsi-governance`：TaskStatus 状态机、七门禁、返工计数、资源流、AnchorSpec、CRDT 权威 join
- `agentrsi-evolution`：严格支配、Artifact/Anchor Scorecard、审批域 v2、commit–reveal、checkpoint 摘要
- `agentrsi-attestation`：EXECUTE / ATTEST / CHALLENGE、收据与阶段字段校验
- `agentrsi-store` / `agentrsi-store-sqlite`：EventStore trait、内存实现、SQLite 持久化（7 张表）
- `agentrsi-runtime`：幂等执行、EnvelopeFactory、Saga、Outbox 消费幂等、多租户配额、服务门面
- `agentrsi-audit`：L1–L6 报告、独立语义 fold（与 writer 分离）
- `agentrsi-cli`：`audit verify/replay/explain/export-proof/diff/verify-checkpoint`
- `agentrsi-py`：PyO3 `decide_json` / `fold_json`（完整 `TaskState` 走语义折叠）/ `verify_jsonl_binding` / `legacy_hash_json` 迁移接口，以及 `KernelSession`（唯一权威写入会话：折叠→decide→V2 信封→原子追加→幂等/journal）
- `agentrsi-conformance`：黄金向量、116 条语料、性质与差分测试

## 构建与验证

本机无 MSVC 链接器，使用 Rust GNU toolchain + 短路径 target：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR=/c/ars
cargo +stable-x86_64-pc-windows-gnu test --workspace
cargo +stable-x86_64-pc-windows-gnu clippy --workspace --all-targets -- -D warnings
cargo +stable-x86_64-pc-windows-gnu fmt --all -- --check
cargo +stable-x86_64-pc-windows-gnu build -p agentrsi-py

# wheel 构建 + 离线安装进 FIDES venv + pytest（7 个文件）
RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu python -m maturin build \
  --manifest-path crates/agentrsi-py/Cargo.toml -o /c/ars/wheels
FIDES/.venv/Scripts/python.exe -m pip install --no-index --no-deps --force-reinstall \
  /c/ars/wheels/agentrsi_py-0.1.0-cp38-abi3-win_amd64.whl
(cd ../FIDES && ./.venv/Scripts/python.exe -m pytest -q --basetemp=<workspace>/agentrsi-core/evidence/_ptmp \
  tests/test_rust_kernel_binding.py tests/test_kernel_authority_cutover.py \
  tests/test_maat_governance.py tests/test_agents_task.py \
  tests/test_canonicalization.py tests/test_merkle.py tests/test_crdt_proofs.py)
```

> 注：本机沙箱对系统临时目录的删除有拦截，pytest 的 `tmp_path` 清理会触发 `safe-delete` 错误；用工作区内的 `--basetemp` 可稳定得到汇总行（当前基线 `81 passed, 7 skipped`）。

`agentrsi-store-sqlite` 使用 `rusqlite/bundled`，需要 C 编译器，故保持独立 workspace。本机通过 `pip install ziglang` 获得 `zig cc`，并用一个轻量代理把 `gcc`/`ar` 调用转发给 zig（过滤 MSVC 风格参数、禁用默认 UBSan），已实际编译并运行：

```bash
export CC="C:/ars/cshim/gcc.exe" AR="C:/ars/cshim/ar.exe"
export CARGO_TARGET_DIR=/c/ars-sqlite
cargo +stable-x86_64-pc-windows-gnu test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml
# 3 passed: snapshot_roundtrip / sqlite_append_is_idempotent_and_atomic / sqlite_detects_version_conflict
```

该 crate 单独通过 `fmt --check` 与 `clippy --all-targets -- -D warnings`。Linux CI 自带 C 编译器，Windows CI 使用 MSVC。

黄金语料重新生成（需 FIDES venv）：

```bash
FIDES/.venv/Scripts/python.exe golden/generate_corpus.py
```

## 切换与生产化证据

| 蓝图条目 | 证据 |
|---|---|
| §2.3(1) 旧格式可验证 | `tests/test_rust_kernel_binding.py::test_legacy_hash_json_reproduces_python_corpus`（116/116） |
| §2.3(2) 跨平台规范化 | `evidence/CROSS_PLATFORM.md`；3 组 TZ/locale 摘要一致；CI ubuntu/windows 比对 `golden/cross_platform_digest.txt` |
| §2.3(3) 零分叉 | `evidence/shadow_report.json`：5 决策 + 116 事件 + 7 生命周期场景（37 步），`decision/hash/lifecycle_divergences` 全为 0 |
| §2.3(4) 权威写入只调 Rust | `FIDES/adl_lite/kernel_authority.py` + `tests/test_kernel_authority_cutover.py`（8 项）：每笔写入有 Rust receipt、journal 从空 store 重建投影、开关键关闭普通 Python registry（含 governed）、无 commit 的 Python 写入被拒、内核拒绝不动投影、返工阈值与 Python oracle 对齐、governed 写入不产生 Python audit 旁路、重试命令幂等 |
| §2.3(5) 独立审计定位分叉 | `agentrsi audit verify/replay/diff`，篡改检测测试 |
| §2.3(6) 并发/幂等/崩溃/重复投递 | `cargo test -p agentrsi-store`（5/5）、`evidence/FAILOVER_DRILL.md` |
| §2.3(7) 现有 pytest 经 binding | `maturin build` 产出 `cp38-abi3` wheel 并离线安装后，81 passed / 7 skipped（binding + 6 个既有测试文件）；无需 PYTHONPATH |
| §2.3(8) 形式化映射 | `schemas/FORMAL-MAPPING.md` |
| RG3 影子无未解释分叉 / Python 写入关闭 | `golden/shadow_report.py`；`ADLRSI_KERNEL_AUTHORITATIVE=1` 生效 |
| RG5 威胁模型 / 演练 / 手册 / 不依赖 Python 写入 | `docs/THREAT_MODEL.md`、`evidence/FAILOVER_DRILL.md`、`docs/RUNBOOKS.md`、cutover 测试 |

## 黄金一致性证据

- Legacy 事件哈希：`8342c6a7…6a1a`（Python 逐字节一致）
- 链哈希序列、Merkle 根 `e31dd30a…fade`、inclusion proof
- `golden/corpus.jsonl`：116 条事件 / 8 场景，Rust 侧逐条复现 Python 哈希与 Merkle 根
- `golden/decisions.json`：5 个 Python GateKeeper 决策向量，Rust 侧 allowed/gate 零分叉（此差分发现并修复了 structure gate 的 event key 映射 bug）
- `golden/shadow_report.py` 生命周期差分：7 场景 / 37 步，Python governed registry oracle vs Rust `KernelSession.commit`，门禁结论与事件字段零分叉（覆盖 happy path、rework accept、circuit breaker 阈值、非法迁移、缺字段、非 holder submit、validator=submitter）
- `evidence/kernel_stream_v2.jsonl`：`KernelSession` 提交的 5 事件流；`audit verify --policy evidence/kernel_policy.json` 为 `pass`，缺 policy 退 `missing_evidence`（退出码 1），策略不匹配退 `policy_ref_mismatch`
- 定点数 `0.1234565 → 123456`（Python round-half-even）

## 第一性原理与对抗性审查（2026-12-20）

审查问题：若只有事件流、Rust store 与公开输入，能否独立复现「允许/拒绝、写了什么、何时等价」？结论以实跑门禁为据，不以文档声明为据。

**发现并修复的真实缺陷**

| 缺陷 | 修复 | 验证 |
|---|---|---|
| Rust circuit breaker 传 `prior_events: []` 且判 `loops >= threshold`，与 Python `prior_loops + 1 >= threshold` 语义分叉 | `HandoffContext` 增加 `holder`/`prior_rework_loops`，`TaskState::decide` 传入折叠计数；改为 `prior + 1 >= threshold` | `circuit_breaker_threshold_matches_python`、`test_rework_threshold_matches_python_oracle` |
| Rust identity 门禁缺 Python governed 预检（submit 非 holder、validator=提交人） | 新增 `RejectionCode::IdentityMismatch` 并在 identity 门禁前置校验 | 生命周期场景 `identity_non_holder_submit`、`validator_is_submitter` |
| `verify_jsonl` 逐行独立验证，多事件流第 2 条起误报 `VersionGap`；未校验 policy 一致性 | 按 `stream_id` 分组整体 `verify_stream`，`from/to` 默认取组内 min/max；提供 policy 时比对 `policy_ref`，不匹配 `policy_ref_mismatch` | `verify_jsonl_groups_multi_event_stream`、`verify_stream_rejects_policy_mismatch`、CLI `audit verify --policy` |
| Python 切换只是「提交事件」而仍由 Python 构造/追加权威事件，不满足 §13.2 单写者 | 新增 PyO3 `KernelSession`（折叠、decide、信封、原子追加、幂等收据、JSONL journal 重放）；`KernelAuthority` 改为发送命令并只投影 Rust 返回信封；governed 关闭 Python gate-audit 写链 | cutover 8 项测试；journal 空 store 重建投影一致 |
| `fold_json` 对完整 `TaskState` 只更新 version/head_hash，不执行语义折叠 | 完整 `TaskState` 走 `Aggregate::fold`；局部状态对象保留旧的头链接行为 | `test_fold_json_performs_semantic_fold_for_full_task_state` |
| 生命周期差分只覆盖 5 个决策向量，未覆盖多步状态机 | `shadow_report.py` 增加 7 场景 37 步 lifecycle 差分 | `lifecycle_divergences: 0` |

**已知残余风险（不伪造消除）**

- 直接裸调 `KernelSession` 时，vocabulary / lineage / 活跃 agent / 资源占用四类门禁因无外部注册表而退化为 pass；生产必须经 `KernelBackedGovernedTaskRegistry`（每次写入先执行完整 Python 七门禁）或后续注入注册表/资源流。
- `ADLRSI_KERNEL_AUTHORITATIVE` 是部署开关：未设置时普通 Python registry 仍可写（用于开发/差分）；生产必须设置。
- `verify_jsonl` / `verify_jsonl_binding` 不验证签名公钥（`public_keys` 目前为空 map），签名摘要只报告不裁决；需接入密钥分发后再作为门禁。
- 外部见证存档、PostgreSQL 多实例故障切换、供应链签名/SBOM 属蓝图 R5 持续阶段。
- CI 配置已更新但未在 GitHub Actions 实跑；本机以相同命令逐项复验。

## 关键设计决策

见 `schemas/ADR-001` 至 `ADR-012`，以及 `schemas/FORMAL-MAPPING.md`（Coq/TLA⁺ 定理—测试映射）。核心边界：

1. 事件是唯一事实来源；状态是投影
2. `decide` / `fold` 纯函数，不读时钟、不生成 ID、不做 IO
3. 单流强一致，跨流显式 Saga
4. 未知 Schema / 缺失证据 / 签名失败绝不静默通过
5. 只有一个权威写入实现；Python 绑定仅为迁移接口
