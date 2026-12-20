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

CI 矩阵 `ubuntu-latest` + `windows-latest` 运行同一套 `fmt`/`clippy`/workspace tests（含 P0 conformance 与 CLI 套件）/SQLite crate 全量（3 baseline + 4 contract + 7 atomicity）/新构建 binding 的 8 个 Python 测试文件/规范摘要比对/证据重生成。摘要基线已提交，任一平台产出不一致即 CI 失败。当前会话只在 Windows 上执行（2026-12-20 全量复跑：Rust 92 passed、SQLite 14 passed、Python 93 passed / 7 skipped、摘要 `9608943e…b6c2` 与基线一致），CI 云端结果未在本地复现，不声称已通过。

## 4. P0 轮跨平台相关证据（2026-12-20）

- `golden/canonical_digest.py` 复跑输出 `9608943e7eddb252928af123bdaf6cc8b2102ca7c78e42fb96e22e2838b6c2`，与 `golden/cross_platform_digest.txt` 一致；
- `golden/shadow_report.py` 复跑：`decision_divergences: 0`, `hash_divergences: 0`, `lifecycle_divergences: 0`, `events: 116`, `decisions: 5`, `lifecycle_steps: 37`；
- 新增 P0 测试全部是确定性输入（固定种子 Ed25519、固定时间戳参数、触发器注入、线程竞争），不依赖宿主时区/locale；线程竞争用例只断言「恰一胜一 `VersionConflict`」/「仅一份行」，不依赖调度顺序；
- CI 中 SQLite 套件与工作区套件分别在 ubuntu 与 windows 上以独立 target 目录执行，binding 每次由当前 commit 的 `agentrsi-py` 重新构建，不复用缓存产物。
