# AgentRSI 审计 / 升级 / 回滚手册

所有命令均在 `agentrsi-core/` 下执行；`CARGO_TARGET_DIR` 使用短路径以避开 Windows 长路径限制。

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR=/c/ars
BIN=/c/ars/debug/agentrsi.exe
```

## 1. 审计手册（可执行）

```bash
# 1.1 验证旧格式单事件导出（无 policy_ref，无需策略）
$BIN audit verify --store evidence/v2_stream.jsonl
$BIN audit replay --stream task:t1 < evidence/v2_stream.jsonl

# 1.2 验证 Rust 内核提交的完整多事件流（必须提供匹配的 PolicySnapshot）
$BIN audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json
$BIN audit replay --stream task:runbook-v2 --policy evidence/kernel_policy.json \
  < evidence/kernel_stream_v2.jsonl

# 1.3 对比快照 head 与重放 head（不一致退出码 1）
$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json \
  < evidence/kernel_stream_v2.jsonl

# 1.4 验证透明检查点摘要（缺见证签名返回 missing_evidence 并退出 1）
$BIN audit verify-checkpoint --checkpoint evidence/checkpoint.json

# 1.5 Python 侧独立审计（同一份 JSONL；传入 policy 才能把 policy_ref 判为证据齐全）
PYTHONPATH=/c/ars/pyimport FIDES/.venv/Scripts/python.exe -c \
  "import json, agentrsi_py as k; \
   print(k.verify_jsonl_binding('evidence/kernel_stream_v2.jsonl', \
     json.dumps({'policy': json.load(open('evidence/kernel_policy.json'))})))"
```

预期：

- 1.1 / 1.2 返回 `"status":"pass"`、`first_divergence:null`、`projection_summary.consistent:true`；
- 1.2 缺 `--policy` 时事件仍被结构/哈希校验，但带 `policy_ref` 的流返回 `missing_evidence` 且退出码 1（不会静默 pass）；
- 同一流的事件在 JSONL 中按 `stream_id` 分组整体验证，多事件不会因逐行校验被误判版本缺口；
- 若提供的策略与事件 `policy_ref` 不一致，返回 `fail` 且 `first_divergence.error_code=policy_ref_mismatch`。

## 2. 升级手册

1. **门禁顺序不可跳过**：`fmt` → `clippy -D warnings` → `cargo test --workspace --all-targets` → 黄金语料/影子报告 → binding pytest。
2. **Schema 变更**：新增 payload 变体必须同步 `FORMAL-MAPPING.md` 与对应测试；命令语义变更必须升 `schema_version`。
3. **版本记录**：`decision_hash` 与 `policy_ref` 随决策落盘；`AnchorSpec.version` 递增并写入 `anchor_chain`，禁止原地修改旧锚点。
4. **发布**：`cargo build --release --workspace`；SQLite crate 单独 workspace 需在 CI 上 `cargo test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml` 通过；PyO3 wheel 需 `maturin build` 并在 FIDES venv 离线安装验证。
5. **证据再生成**：
   ```bash
   PYTHONPATH=C:\\ars\\pyimport FIDES/.venv/Scripts/python.exe golden/generate_kernel_evidence.py
   PYTHONPATH=C:\\ars\\pyimport FIDES/.venv/Scripts/python.exe golden/shadow_report.py
   ```
6. **切换**：影子报告 `zero_divergence:true` 后，设置 `ADLRSI_KERNEL_AUTHORITATIVE=1` 关闭 Python 权威写入；设置 `ADLRSI_KERNEL_JOURNAL=<path>` 启用 Rust 权威存储的追加日志（空存储启动时自动重放）。

## 3. 回滚手册

| 场景 | 操作 | 判定 |
|---|---|---|
| 影子期出现分叉 | 关闭 Rust 影子决策，保持 Python 写者；提交分叉样本 | `shadow_report.json` 中 `zero_divergence:false` |
| 切换后决策异常 | 停止所有写入；保留 `ADLRSI_KERNEL_JOURNAL`；排查后按 runbook 1.2 重放验证；**仅在确认无未投影事件且未发生双写窗口时**才可恢复 Python 写者 | `audit replay` pass，head 与最后回执一致 |
| 数据损坏 | 从最近快照或 journal 前缀恢复，`audit replay` 重放至 head，用 `audit diff` 比对 | `consistent:true` |
| 需要完全回退到旧内核 | 恢复上一版本二进制 + 上一版本 `Cargo.lock`；旧事件保持 V1 只读验证，不重写 | `audit verify` 全部 pass |

**单写者约束**：回滚过程中禁止 Python 与 Rust 同时接受权威写入。`ADLRSI_KERNEL_AUTHORITATIVE=1` 时普通 Python registry 直接抛 `single_writer`，只有 kernel-backed registry 可以提交命令；`KernelSession.commit` 是唯一写入入口，Python 只投影 Rust 返回的已提交信封。

## 4. 故障恢复演练

见 `evidence/FAILOVER_DRILL.md`。覆盖：并发追加、重复命令、失败追加不留半链、重放确定性、journal 空存储重建投影、快照 head 比对、决策拒绝后投影不变。

## 5. 证据清单

- `evidence/shadow_report.json`：5 个决策向量 + 116 条旧格式事件 + 7 个完整生命周期场景（37 步）零分叉
- `evidence/kernel_stream_v2.jsonl` / `kernel_policy.json` / `kernel_snapshot.json`：Rust `KernelSession` 提交的 5 事件流与策略/快照
- `evidence/v2_stream.jsonl`：旧审计夹具
- `evidence/FAILOVER_DRILL.md`：恢复演练记录
- `docs/THREAT_MODEL.md`：生产威胁模型评审（含残余风险）
