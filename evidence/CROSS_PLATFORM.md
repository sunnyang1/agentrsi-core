# 跨平台规范化一致性证据

目标：蓝图 §2.3(2)「新格式事件在支持平台上产生一致的规范化字节、哈希和重放状态」。

## 1. 本地多时区 / 多 locale 实测

同一份 116 条旧格式黄金语料，通过 Rust binding 的 `legacy_hash_json` 重算每条规范哈希并串联求 SHA-256：

| 环境 | 摘要 |
|---|---|
| `TZ=UTC LC_ALL=C` | `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2` |
| `TZ=Asia/Shanghai LC_ALL=zh_CN.UTF-8` | `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2` |
| `TZ=America/Toronto LC_ALL=en_US.UTF-8` | `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2` |

基线文件：`golden/cross_platform_digest.txt`；复现命令：`python golden/canonical_digest.py`（需 binding 在 PYTHONPATH）。

结论：规范化字节与哈希不受时区/locale 影响；Python 侧 `json.dumps(sort_keys=True, default=str)` 与 Rust `CanonicalV1Legacy` 逐字节一致（见 `evidence/shadow_report.json` 的 116/116）。

## 2. 重放状态一致性

- `golden/vectors.json` 中的链哈希序列、Merkle 根和 inclusion proof 由 Rust 侧逐条复现。
- `cargo test -p agentrsi-conformance replay_is_deterministic` 证明同一 payload 序列两次 replay 得到完全相同的状态。
- `agentrsi audit replay --stream task:t1 < evidence/v2_stream.jsonl` 返回 `status:pass` 且 `projection_summary.consistent:true`。

## 3. 跨操作系统

CI 矩阵 `ubuntu-latest` + `windows-latest` 运行同一套 `fmt`/`clippy`/workspace tests（含 P0 conformance 与 CLI 套件）/SQLite crate 全量（3 baseline + 4 contract + 7 atomicity + 3 tenant/migration）/新构建 binding 的 8 个 Python 测试文件/规范摘要比对/证据重生成。摘要基线已提交，任一平台产出不一致即 CI 失败。当前会话只在 Windows 上执行（2026-12-20 独立边界复审后全量复跑：Rust 97 passed、SQLite 17 passed、Python 95 passed / 7 skipped、摘要 `9608943e…b6c2` 与基线一致，见 §5），CI 云端结果未在本地复现，不声称已通过。

## 4. P0 轮跨平台相关证据（2026-12-20）

- `golden/canonical_digest.py` 复跑输出 `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2`，与 `golden/cross_platform_digest.txt` 一致；
- `golden/shadow_report.py` 复跑：`decision_divergences: 0`, `hash_divergences: 0`, `lifecycle_divergences: 0`, `events: 116`, `decisions: 5`, `lifecycle_steps: 37`；
- 新增 P0 测试全部是确定性输入（固定种子 Ed25519、固定时间戳参数、触发器注入、线程竞争），不依赖宿主时区/locale；线程竞争用例只断言「恰一胜一 `VersionConflict`」/「仅一份行」，不依赖调度顺序；
- CI 中 SQLite 套件与工作区套件分别在 ubuntu 与 windows 上以独立 target 目录执行，binding 每次由当前 commit 的 `agentrsi-py` 重新构建，不复用缓存产物。

## 5. P0 独立边界复审后的跨平台证据（2026-12-20）

- 全量 Windows 本地复跑：Rust 工作区 97 passed / 0 failed（P0 31 个，含新增 `p0_tenant_isolation` 3 与 CLI +2）；SQLite crate 17 passed / 0 failed（含 `p0_tenant_isolation` 3，其中 1 个为旧 v1 schema 迁移）；Python 8 文件 95 passed / 7 skipped；`golden/canonical_digest.py` 仍输出 `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2`，与 `golden/cross_platform_digest.txt` 一致；`golden/shadow_report.py` 零分歧。
- 新增测试均为确定性输入：租户隔离使用固定 `tenant-a` / `tenant-b` 字符串、固定 `command_id` 与固定历史时间戳；迁移用例显式写入 v1 schema 行后重开数据库；CLI diff 交换用例只交换固定两条事件；Python 旧绑定拒绝用例显式删除 `KERNEL_CONTRACT_VERSION` 属性。不依赖宿主时区/locale/文件系统顺序。
- CI（`.github/workflows/ci.yml`）已把 `p0_tenant_isolation`、SQLite `p0_tenant_isolation`、混合 verify 不出 pass、`audit diff --policy --mode hash_only` 正例与重排反例、以及新旧 binding 契约版本导入写入双平台步骤。
- 云端实测（push `0e63c33`，run `50605651779`）：`test (ubuntu-latest)` success、`test (windows-latest)` success、`corpus-reproducibility` success（GitHub Actions API 查询结果），双平台均跑通新增探针与证据重生成步骤。

## 6. P1 轮跨平台相关证据（2026-12-20）

- Windows 本地全量复跑：Rust 工作区 **105 passed / 0 failed**（P1 新增 8：`p1_signed_evidence` 4、`p1_audit_coverage` 2、`p1_cli_signed_evidence` 2）；SQLite crate **19 passed / 0 failed**（新增 `p1_fault_semantics` 2）；Python 8 文件 **98 passed / 7 skipped**（新增 3 个 P1 用例）；`golden/canonical_digest.py` 仍输出 `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2`；`golden/shadow_report.py` 零分歧。
- 确定性输入：签名测试使用固定测试种子（writer `0x57*32`、snapshot `0x58*32`，均为公开演练密钥），所有输入、时间戳与命令序列固定；读取故障测试只通过 SQLite 触发器/DROP/损坏固定字节构造；未知 schema 使用固定 `SchemaVersion(3)`。Ed25519（`ed25519-dalek`）与 SHA-256 输出跨平台一致。
- 证据字节跨平台一致：`golden/generate_kernel_evidence.py` 显式 `newline="\n"`，`sign_runbook_snapshot` / `sign_runbook_checkpoint` 使用显式 `\n` 与 `serde_json::to_string_pretty`；`kernel_stream_v2.jsonl`、`kernel_policy.json`、`kernel_snapshot.json`、`kernel_keyring.json`、`checkpoint.json` 均为 LF，CI 在双平台重新生成后执行 `git diff --exit-code -- <evidence files>`，任一平台字节不同即失败。
- CI（`.github/workflows/ci.yml`）已把 P1 套件（`p1_signed_evidence`、`p1_audit_coverage`、`p1_cli_signed_evidence`、SQLite `p1_fault_semantics`）、签名证据重生成与零 diff 校验、以及带 keyring 的 full verify/replay/diff 正例、无 keyring 与无 provenance 快照反例写入 ubuntu/windows 双平台。
- 云端 CI 结果：core run `50609619473`（commit `1e11941`）attempt 1 因 FIDES checkout 竞态失败（旧 FIDES 契约版本 v2 对新 binding v3），FIDES `d87c7fc` 推送后 rerun attempt 2 三个任务（ubuntu、windows、corpus-reproducibility）全部 success；双平台均执行了 P1 套件与签名证据重生成零 diff 校验。FIDES `6a3ee42` 的 test-fast 四版本 / test-slow / benchmark / Compliance Ready 均 success；其 `lint` 任务仍为 15 个基线 mypy 类型错误（本轮未修复），如实记录不冒充全绿。

## 7. P1.3 透明归档轮跨平台相关证据（2026-12-20）

- Windows 本地全量复跑：Rust 工作区 **123 passed / 0 failed**（新增 `agentrsi-transparency` 单元测试 12、`p1_transparency_archive` 3、`p1_cli_transparency` 3；其余 105 为 P0/P1 既有套件，零回归）；SQLite crate **19 passed / 0 failed**；Python 8 文件 **98 passed / 7 skipped**；`golden/canonical_digest.py` 仍输出 `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2`；`golden/shadow_report.py` 零分歧。
- 确定性输入：透明归档测试全部使用固定种子 Ed25519 密钥（演练见证 `0x42*32`；conformance 见证 `0x29*32` / `0x2a*32`；CLI 见证 `0x3d*32` / `0x3e*32`）与固定检查点/流头；Merkle 哈希使用 SHA-256 + 显式字节序与长度前缀，不依赖 `HashMap` 顺序、时区或 locale；CLI 报告字段来自固定结构体序列化。
- 证据字节跨平台一致：`build_runbook_archive` 使用 `serde_json::to_string_pretty` + 显式 `\n`，`evidence/transparency_archive.json` 为 LF；CI 在 ubuntu 与 windows 均重新生成并 `git diff --exit-code` 校验 `transparency_archive.json` 与既有签名证据文件。
- CI（`.github/workflows/ci.yml`）已把 `p1_transparency_archive`、`p1_cli_transparency`、`agentrsi-transparency` 单元测试、透明归档证据重生成零 diff 校验、以及 `audit verify-archive` 正例（含 `--checkpoint`）与缺 keyring / 不足法定人数 / 篡改树头反例写入双平台步骤。
- 云端 CI 结果：core push `b1c4630` → run `50627954094`，`test (ubuntu-latest)`、`test (windows-latest)`、`corpus-reproducibility` 三个任务全部 success（attempt 1）；双平台均跑通 P1.3 套件、透明归档证据重生成零 diff 校验与 `audit verify-archive` 正反例 smoke。
