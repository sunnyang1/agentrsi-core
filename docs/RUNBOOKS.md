# AgentRSI 审计 / 升级 / 回滚手册

所有命令均在 `agentrsi-core/` 下执行；`CARGO_TARGET_DIR` 使用短路径以避开 Windows 长路径限制。

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR=/c/ars
BIN=/c/ars/debug/agentrsi.exe
```

## 1. 审计手册（可执行）

> ADR-011 契约：默认 `--mode full` 要求每个事件都有可验证签名，且 `audit diff` 在 full 模式下还要求快照带可被 `--keyring` 验证的 provenance 签名（绑定 `stream_id` / `stream_version` / `head_hash`）。历史无签名夹具或仅头哈希的旧快照必须显式传 `--mode hash_only`（输出 `mode: hash_only` / `snapshot_provenance: not_verified_hash_only`，不冒充完整签名验证）。空输入、畸形 JSONL、缺失流/快照/head、无策略证据均非零退出。

```bash
# 1.1 验证旧格式单事件导出（无 policy_ref、无签名 -> 显式 legacy 模式）
$BIN audit verify --store evidence/v2_stream.jsonl --mode hash_only
$BIN audit replay --stream task:t1 --mode hash_only < evidence/v2_stream.jsonl

# 1.2 验证 Rust 内核提交的完整多事件流（必须提供匹配的 PolicySnapshot）
#     full 模式（推荐）：每个事件都由 did:key:runbook-writer@1 签名，必须带 keyring
$BIN audit verify --store evidence/kernel_stream_v2.jsonl \
  --policy evidence/kernel_policy.json --keyring evidence/kernel_keyring.json
$BIN audit replay --stream task:runbook-v2 --policy evidence/kernel_policy.json \
  --keyring evidence/kernel_keyring.json < evidence/kernel_stream_v2.jsonl
#     历史兼容：显式 hash_only（跳过签名验签，但仍做 L1/L2/L4/L5 校验）
$BIN audit verify --store evidence/kernel_stream_v2.jsonl --policy evidence/kernel_policy.json --mode hash_only

# 1.3 对比快照：先完整重放校验（顺序/版本/前向链/哈希/独立语义折叠/策略/签名），
#     再校验快照元数据与 provenance 签名，最后比较 head
$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json \
  --policy evidence/kernel_policy.json --keyring evidence/kernel_keyring.json \
  < evidence/kernel_stream_v2.jsonl
#     显式 legacy 模式（不验 provenance，但已有元数据仍必须匹配；输出 snapshot_provenance=not_verified_hash_only）
$BIN audit diff --stream task:runbook-v2 --snapshot evidence/kernel_snapshot.json \
  --policy evidence/kernel_policy.json --mode hash_only \
  < evidence/kernel_stream_v2.jsonl

# 1.4 验证透明检查点：必须提供版本化 keyring，缺公钥/无见证/伪造签名均非零退出
$BIN audit verify-checkpoint --checkpoint evidence/checkpoint.json \
  --keyring evidence/checkpoint_keyring.json

# 1.5 验证外部透明度归档（ADR-013）：追加式检查点日志 + 见证签名树头；
#     --checkpoint 证明某检查点被 Merkle 树包含；--prior-tree-head 证明只追加不回滚
$BIN audit verify-archive --archive evidence/transparency_archive.json \
  --keyring evidence/checkpoint_keyring.json \
  --checkpoint evidence/checkpoint.json
#     缺 keyring / 缺公钥 / 不足法定人数 -> missing_evidence（退出 1）
$BIN audit verify-archive --archive evidence/transparency_archive.json --min-witnesses 2
#     若持有旧的已签名树头文件（{"log_id","tree_size","root_hash","witness_signatures"}）：
$BIN audit verify-archive --archive evidence/transparency_archive.json \
  --keyring evidence/checkpoint_keyring.json --prior-tree-head <prior_tree_head.json>

# 1.6 Python 侧独立审计（同一份 JSONL；full 模式需传 keyring_path）
PYTHONPATH=/c/ars/pyimport FIDES/.venv/Scripts/python.exe -c \
  "import json, agentrsi_py as k; \
   print(k.verify_jsonl_binding('evidence/kernel_stream_v2.jsonl', \
     json.dumps({'policy': json.load(open('evidence/kernel_policy.json')), \
                 'keyring_path': 'evidence/kernel_keyring.json', 'mode': 'full'})))"
```

预期：

- 上述 1.1 返回 `status: pass`、`first_divergence: null`、`projection_summary.consistent: true`（显式 `mode: hash_only`）；1.2 full 模式返回 `status: pass`、`mode: full`、`verified: 5`、`missing_key: 0`、`failed: 0`、`unsigned: 0`；1.3 full 模式返回 `consistent: true`、`snapshot_authentic: true`、`snapshot_provenance: verified`；
- `audit verify` 先判定全部分组报告再输出：混合输入（若干合法行 + 任意非法行）退出码 1 且 stdout 不出现任何 `"status":"pass"`；
- `audit diff` 若事件被重排、版本缺失、前向链断裂、哈希被篡改或语义折叠不一致，即使末事件哈希未变也退出 1，输出 `consistent: false` 与 `first_divergence.error_code = stream_verification_failed`；仅 head 不一致时为 `head_mismatch`；
- `audit diff` 在 full 模式下对快照要求元数据与 provenance：缺 `stream_id`/`stream_version` → `snapshot_metadata_missing`；元数据不匹配 → `snapshot_stream_mismatch` / `snapshot_version_mismatch`；无 provenance → `snapshot_unsigned`；缺公钥 → `snapshot_key_missing`；伪造/错签 → `snapshot_signature_invalid`；`hash_only` 下已有元数据不匹配仍拒绝；
- 旧调用 `audit diff` 不带 `--policy` / `--mode` 时按默认 `full` 模式要求策略、keyring 与签名，缺失返回 `missing_evidence` / `snapshot_key_missing` / `snapshot_unsigned` 并退出 1（fail-closed）；
- 默认 full 模式对无签名流返回 `missing_evidence` 且退出码 1；缺 `--policy` 即使 hash_only 也返回 `missing_evidence`；
- 未知 `schema_version` 事件在 full 与 hash_only 下均返回 `unsupported`，`first_divergence.error_code = unsupported_schema_version`，不会按普通哈希不匹配或 pass 处理；
- 租户隔离属存储契约：内存与 SQLite 均以 `(tenant, stream_id)` 为键、审计记录以 `(tenant, audit_id)` 命名空间隔离；他租户不能追加/读取/重放/折叠本租户流，两租户同 `command_id` 各自得到独立拒绝收据与审计；SQLite 旧库打开时自动从 `user_version=1` 迁移到 2（保留原有 tenant 与全部事件）；
- 存储读取故障（SQLite 表缺失、行字节损坏、锁中毒）返回错误：Rust 为 `StorageUnavailable` / `Other`，Python 读方法抛 `ValueError`，`KernelSession.commit` 返回拒绝码 `StoreError`，绝不伪装成空集合或 `None`；
- 资源占用/释放产生可审计事件：`resource.claimed` 先于 `task.claimed`，`resource.released` 先于 `task.validated` / `task.closed`，资源状态 `version` / `head_hash` 随流推进并纳入独立语义折叠校验；
- 策略快照与事件 `policy_ref` 不一致时返回 `fail`、`first_divergence.error_code=policy_ref_mismatch`；
- 签名按 `(signer, key_version)` 查 keyring：坏签名 `fail`、缺公钥/需签未签 `missing_evidence`；旧密钥版本历史事件仍可按旧公钥验证；仅全部通过才 `pass`；
- 检查点签名绑定 `CHECKPOINT_DOMAIN_V2 || checkpoint_id || 0x00 || digest`；无见证或 keyring 缺公钥 → `missing_evidence`，错签名/篡改摘要/篡改 `checkpoint_id` → `fail`；快照 provenance 使用独立域 `SNAPSHOT_DOMAIN_V2 || len(stream_id) || stream_id || stream_version || head_hash`，检查点/事件签名不能通过快照验签。
- 透明度归档（`agentrsi.transparency-archive.v1`）：任一条目 `index` / `prev_entry_hash` / `entry_hash` / `checkpoint_digest` 不匹配、Merkle 根或树头大小不符、重复检查点、见证签名无效 → `fail` 并退出 1；缺 keyring/公钥、无见证签名或去重后的有效见证数不足 `--min-witnesses` → `missing_evidence`；未知 `schema` → `unsupported`；`--checkpoint` 不在归档中 → `checkpoint_not_in_archive`；`--prior-tree-head` 树头更大/同大小不同根/前缀根不匹配 → `tree_head_rollback` / `tree_head_equivocation` / `consistency_invalid`；树头见证签名域为 `TRANSPARENCY_TREE_HEAD_DOMAIN_V2`，条目哈希与 Merkle 叶/节点均使用独立域，检查点签名不能冒充树头签名。

## 2. 升级手册

1. **门禁顺序不可跳过**：`fmt`（workspace + SQLite crate）→ `clippy -D warnings`（两边）→ `cargo test --workspace --all-targets`（含 `p0_command_receipt` / `p0_governance_parity` / `p0_audit_fail_closed` / `p0_tenant_isolation` / `p0_cli_fail_closed` / `p1_signed_evidence` / `p1_audit_coverage` / `p1_transparency_archive` / `agentrsi-transparency` 单元测试 / `p1_cli_signed_evidence` / `p1_cli_transparency`）→ SQLite crate 全量测试（含 `p0_store_contract` / `p0_atomicity` / `p0_tenant_isolation` / `p1_fault_semantics`）→ 当前 commit 新构建 binding 下的 Python 套件（含 `test_kernel_adversarial.py` 的跨租户、旧绑定拒绝、签名闭环、生产门禁与读取故障用例）→ shadow report → 证据与规范摘要。当前基线：Rust 123 passed、SQLite 19 passed、Python 98 passed / 7 skipped。
2. **Schema 变更**：新增 payload 变体必须同步 `FORMAL-MAPPING.md` 与对应测试；命令语义变更必须升 `schema_version`；SQLite store schema 变更必须升 `PRAGMA user_version` 并在 `create_schema` 中提供旧版本迁移路径（v1→v2：表按 `(tenant_id, stream_id)` 重建，保留原 `streams.tenant_id` 的事件与审计数据）。
3. **版本记录**：`decision_hash` 与 `policy_ref` 随决策落盘；`AnchorSpec.version` 递增并写入 `anchor_chain`，禁止原地修改旧锚点。
4. **发布**：`cargo build --release --workspace`；SQLite crate 单独 workspace 需在 CI 上 `cargo test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml` 通过；PyO3 wheel 需 `maturin build` 并在 FIDES venv 离线安装验证。
5. **证据再生成**（binding 必须在当前 commit 上重新构建）：
   ```bash
   cargo build -p agentrsi-py
   PYTHONPATH=$(python golden/binding_path.py) FIDES/.venv/Scripts/python.exe golden/generate_kernel_evidence.py
   cargo run -p agentrsi-evolution --example sign_runbook_snapshot
   cargo run -p agentrsi-evolution --example sign_runbook_checkpoint
   cargo run -p agentrsi-transparency --example build_runbook_archive
   PYTHONPATH=$(python golden/binding_path.py) FIDES/.venv/Scripts/python.exe golden/shadow_report.py
   ```
   `generate_kernel_evidence.py` 产出带事件签名（`did:key:runbook-writer@1`）的 `kernel_stream_v2.jsonl`、策略与基础快照；`sign_runbook_snapshot` 为快照写入 provenance 并生成 `kernel_keyring.json`；`sign_runbook_checkpoint` 重签检查点；`build_runbook_archive` 由检查点确定性生成透明归档 `transparency_archive.json`（条目链、Merkle 根与树头见证签名）。所有证据文件统一 LF，重生成后与提交内容逐字节一致（CI 以 `git diff --exit-code` 校验）。
6. **切换**：影子报告 `zero_divergence:true` 后，设置 `ADLRSI_KERNEL_AUTHORITATIVE=1` 关闭 Python 权威写入；同时必须设置 `ADLRSI_KERNEL_DB=<sqlite path>`、`ADLRSI_KERNEL_KEYRING=<keyring json path>` 与 `ADLRSI_KERNEL_SIGNING_KEY=<signing key json path>`（或显式传 `db_path`/`keyring_path`/`signing_key_path`），缺任一文件、签名密钥未在 keyring 注册/公钥不一致、binding 加载失败或 `session.signing_enabled()` 为假即启动失败。权威提交只走 SQLite 单事务（事件/head/收据/决策证据/审计/Outbox/资源）；`ADLRSI_KERNEL_JOURNAL` 仅导出/迁移/离线审计格式，不能作为写存储。生产模式下 Python `verify_jsonl` 必须使用 full 模式，拒绝 `hash_only`。

## 3. 回滚手册

| 场景 | 操作 | 判定 |
|---|---|---|
| 影子期出现分叉 | 关闭 Rust 影子决策，保持 Python 写者；提交分叉样本 | `shadow_report.json` 中 `zero_divergence:false` |
| 切换后决策异常 | 停止所有写入；保留 `ADLRSI_KERNEL_DB` SQLite 文件；排查后用 `audit replay` 对导出 JSONL 验证，并用 `audit diff` 对齐 head；**仅在确认无未投影事件且未发生双写窗口时**才可恢复 Python 写者 | `audit replay` 显式模式 pass，head 与最后回执一致 |
| 数据损坏 | 从 SQLite 备份/最近快照恢复；导出事件后 `audit replay` 重放至 head，用 `audit diff` 比对 | `consistent:true` |
| 需要完全回退到旧内核 | 恢复上一版本二进制 + 上一版本 `Cargo.lock`；旧事件保持 V1 只读验证，不重写 | `audit verify --mode hash_only` 全部 pass |

**单写者约束**：回滚过程中禁止 Python 与 Rust 同时接受权威写入。`ADLRSI_KERNEL_AUTHORITATIVE=1` 时普通 Python registry 直接抛 `single_writer`，只有 kernel-backed registry 可以提交命令；`KernelSession.commit` 是唯一写入入口，Python 只投影 Rust 返回的已提交信封。JSONL journal 是导出/离线格式，不是权威写路径。

## 4. 故障恢复演练

见 `evidence/FAILOVER_DRILL.md`。覆盖：并发追加、重复命令（含拒绝收据重放）、失败追加不留半链、SQLite 单事务原子回滚、重放确定性、快照 head 比对、决策拒绝后投影不变、生产缺配置启动失败。

## 5. 证据清单

- `evidence/shadow_report.json`：5 个决策向量 + 116 条旧格式事件 + 7 个完整生命周期场景（37 步）零分叉
- `evidence/kernel_stream_v2.jsonl` / `kernel_policy.json` / `kernel_snapshot.json` / `kernel_keyring.json`：Rust `KernelSession` 提交的 5 事件签名流（`did:key:runbook-writer@1`）、策略与带 provenance 签名的快照（`did:key:runbook-snapshot@1`）；完整重生成命令：`generate_kernel_evidence.py` → `cargo run -p agentrsi-evolution --example sign_runbook_snapshot`
- `evidence/checkpoint.json` / `checkpoint_keyring.json`：固定测试见证密钥签名的透明检查点与版本化公钥环（显式演练用，不用于生产）
- `evidence/transparency_archive.json`：追加式透明归档（ADR-013），由检查点确定性生成；条目链 + Merkle 根 `5ad84d3a…cf9e` + 树头见证签名，`audit verify-archive` 与 `--checkpoint` 包含性证明通过
- `evidence/v2_stream.jsonl`：旧审计夹具（无签名，显式 `--mode hash_only`）
- `evidence/FAILOVER_DRILL.md`：恢复演练记录（§6 为 P1 闭环复验，§7 为 P1.3 透明归档）
- `docs/THREAT_MODEL.md`：生产威胁模型评审（含残余风险）
- `docs/ADR-013-TRANSPARENCY-ARCHIVE.md`：透明归档 schema、Merkle 证明算法、验证状态与残余风险
- P0 边界验收回归：`crates/agentrsi-conformance/tests/p0_tenant_isolation.rs`（内存 3）、`crates/agentrsi-store-sqlite/tests/p0_tenant_isolation.rs`（SQLite 3，含 v1→v2 迁移）、`crates/agentrsi-cli/tests/p0_cli_fail_closed.rs`（7，含混合输入不出 pass 与 diff 真实校验）、FIDES `tests/test_kernel_adversarial.py`（跨租户隔离 + 旧绑定缺契约版本拒绝）
- P1 回归：`crates/agentrsi-conformance/tests/p1_signed_evidence.rs`（4）、`p1_audit_coverage.rs`（2）、`crates/agentrsi-store-sqlite/tests/p1_fault_semantics.rs`（2）、`crates/agentrsi-cli/tests/p1_cli_signed_evidence.rs`（2）、FIDES `test_kernel_adversarial.py` 中签名闭环/生产签名门禁/SQLite 读取故障 3 个用例
- P1.3 透明归档回归：`crates/agentrsi-transparency` 单元测试（12：Merkle 全尺寸穷举 + 归档验证/篡改/域分离/一致性与回滚）、`crates/agentrsi-conformance/tests/p1_transparency_archive.rs`（3）、`crates/agentrsi-cli/tests/p1_cli_transparency.rs`（3）
