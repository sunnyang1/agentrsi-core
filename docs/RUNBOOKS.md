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
- 租户隔离属存储契约：内存与 SQLite 均以 `(tenant, stream_id)` 为键、审计记录以 `(tenant, audit_id)` 命名空间隔离；他租户不能追加/读取/重放/折叠本租户流，两租户同 `command_id` 各自得到独立拒绝收据与审计；SQLite 旧库打开时自动从 `user_version=1` 迁移到 v3，并把 v2 outbox 迁移为 `(tenant_id, message_id)` 复合键和租约列（无法确定租户的旧行落入空租户，不可被任何合法租户认领）；
- 审计/CLI 流身份同为 `(tenant, stream_id)`：`audit verify` 报告显式带 `tenant` 并按租户分组；`replay` / `diff` / `export-proof` 在未指定 `--tenant` 且同流名跨租户出现时退出 1；`explain` 对跨租户事件 ID 冲突失败关闭（`--tenant` 可消除歧义），`export-proof` 只包含所选租户的事件哈希；历史事件哈希不重写；
- outbox 以 `(tenant_id, message_id)` 为身份并带 `claimed_by` 租约；`claim_outbox` / `ack_outbox` / `fail_outbox` 为受信任 consumer 提供租约、确认与重试，Memory/SQLite/PostgreSQL 语义一致；`agentrsi_runtime::OutboxConsumer` 面向单租户运行 handler；PyO3 暴露同组 outbox 方法，Python `KernelAuthority.outbox(tenant=None)` 支持租户读取；
- 租户审计读取使用 `EventStore::audit_records_for(&TenantId)`；PyO3 导出 `KernelSession.audit_records_for_json(tenant)`，Python `KernelAuthority.audit_records(tenant=None)` 在有租户参数时返回该租户记录；PostgreSQL 同时依赖 RLS 与显式 `tenant_id` 过滤，owner/superuser 连接也不能通过该 API 泄漏其他租户审计；
- 存储读取故障（SQLite 表缺失、行字节损坏、锁中毒）返回错误：Rust 为 `StorageUnavailable` / `Other`，Python 读方法抛 `ValueError`，`KernelSession.commit` 返回拒绝码 `StoreError`，绝不伪装成空集合或 `None`；
- 资源占用/释放产生可审计事件：`resource.claimed` 先于 `task.claimed`，`resource.released` 先于 `task.validated` / `task.closed`，资源状态 `version` / `head_hash` 随流推进并纳入独立语义折叠校验；
- 策略快照与事件 `policy_ref` 不一致时返回 `fail`、`first_divergence.error_code=policy_ref_mismatch`；
- 签名按 `(signer, key_version)` 查 keyring：坏签名 `fail`、缺公钥/需签未签 `missing_evidence`；旧密钥版本历史事件仍可按旧公钥验证；仅全部通过才 `pass`；
- 旧 V2 检查点签名绑定 `CHECKPOINT_DOMAIN_V2 || checkpoint_id || 0x00 || digest`，无见证或 keyring 缺公钥 → `missing_evidence`，错签名/篡改摘要/篡改 `checkpoint_id` → `fail`；旧快照 provenance 使用独立域 `SNAPSHOT_DOMAIN_V2 || len(stream_id) || stream_id || stream_version || head_hash`。新 V3 检查点/快照将 `tenant` 纳入流身份并使用 `CHECKPOINT_DOMAIN_V3` / `SNAPSHOT_DOMAIN_V3`，只改租户即令旧摘要、见证签名和包含证明失效；旧 V2 检查点若重复同一 `stream_id` 无法确定租户语义，返回 `unsupported` / `ambiguous_tenant_identity`，不猜测解释。
- 透明度归档（`agentrsi.transparency-archive.v1` 只读兼容；`agentrsi.transparency-archive.v3` 使用 V3 流头，`.v2` 仅当实际携带 V3 流头时接受）：任一条目 `index` / `prev_entry_hash` / `entry_hash` / `checkpoint_digest` 不匹配、Merkle 根或树头大小不符、重复检查点、见证签名无效 → `fail` 并退出 1；缺 keyring/公钥、无见证签名或去重后的有效见证数不足 `--min-witnesses` → `missing_evidence`；未知 `schema` → `unsupported`；`--checkpoint` 不在归档中 → `checkpoint_not_in_archive`；`--prior-tree-head` 树头更大/同大小不同根/前缀根不匹配 → `tree_head_rollback` / `tree_head_equivocation` / `consistency_invalid`；V1 使用 `TRANSPARENCY_*_DOMAIN_V2`，V3 使用 `TRANSPARENCY_*_DOMAIN_V3` 与 `CHECKPOINT_DOMAIN_V3`，检查点签名不能冒充树头签名。

## 2. 升级手册

1. **门禁顺序不可跳过**：`fmt`（workspace + SQLite/PostgreSQL crate）→ `clippy -D warnings`（三处）→ `cargo test --workspace --all-targets`（含 `p0_command_receipt` / `p0_governance_parity` / `p0_audit_fail_closed` / `p0_tenant_isolation` / `p0_cli_fail_closed` / `p04_tenant_audit_identity` / `p1_signed_evidence` / `p1_audit_coverage` / `p1_transparency_archive` / `agentrsi-transparency` 单元测试 / `p1_cli_signed_evidence` / `p1_cli_transparency` / `agentrsi-crypto` `release_manifest` 3 个测试）→ SQLite crate 全量测试（含 `p0_store_contract` / `p0_atomicity` / `p0_tenant_isolation` / `p1_fault_semantics`）→ PostgreSQL crate 全量测试（需 `AGENTRSI_POSTGRES_TEST_URL` 和 `--features postgres-integration`，含 `pg_store_contract` / `pg_atomicity` / `pg_rls` / `pg_faults` / `pg_migration`）→ PyO3 PostgreSQL session 集成测试（构建当前 binding、`cargo run -p agentrsi-store-postgres --example install_schema -- "$AGENTRSI_POSTGRES_TEST_URL"`、运行 `PYTHONPATH=$(python golden/binding_path.py) python crates/agentrsi-py/python/agentrsi_py/test_postgres_session.py`）→ 当前 commit 新构建 binding 下的 Python 套件（含 `test_kernel_adversarial.py` 的跨租户、旧绑定拒绝、签名闭环、生产门禁与读取故障用例）→ shadow report → 证据与规范摘要 → 供应链门禁（SBOM `--check`、`check_licenses.py`、cargo-deny、`supply_chain_drill.py`）。当前基线：Rust 135 passed、SQLite 22 passed、PostgreSQL 19 passed、live Python PostgreSQL session smoke 1 passed、Python 99 passed / 7 skipped。
2. **Schema 变更**：新增 payload 变体必须同步 `FORMAL-MAPPING.md` 与对应测试；命令语义变更必须升 `schema_version`；SQLite store schema 变更必须升 `PRAGMA user_version` 并在 `create_schema` 中提供旧版本迁移路径（v1→v2：表按 `(tenant_id, stream_id)` 重建，保留原 `streams.tenant_id` 的事件与审计数据；v2→v3：outbox 增加 tenant_id/claimed_by 并改为 `(tenant_id, message_id)` 主键）。
3. **版本记录**：`decision_hash` 与 `policy_ref` 随决策落盘；`AnchorSpec.version` 递增并写入 `anchor_chain`，禁止原地修改旧锚点。
4. **发布**：`cargo build --release --workspace`；SQLite crate 为独立 workspace，PostgreSQL crate 已并入根 workspace（通过 `postgres-integration` feature 启用数据库测试）；CI 以 `cargo test --manifest-path crates/agentrsi-store-sqlite/Cargo.toml`、`cargo test --manifest-path crates/agentrsi-store-postgres/Cargo.toml --features postgres-integration` 与上述 `install_schema` 示例 + `test_postgres_session.py` smoke 验证；正式发布通过 `v*` tag 触发 `.github/workflows/release.yml`（需仓库 secret `RELEASE_SIGNING_KEY_HEX`，缺失即失败关闭），产物包含二进制、`SHA256SUMS`、`sbom.cdx.json`、`release_manifest.json`、`release_manifest.sig.json`、`release_keyring.json` 与 GitHub OIDC 构建来源证明；PyO3 wheel 需 `maturin build` 并在 FIDES venv 离线安装验证（wheel 不在当前签名发布清单覆盖范围内，见 ADR-015 残余风险）。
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
- `evidence/FAILOVER_DRILL.md`：恢复演练记录（§6 为 P1 闭环复验，§7 为 P1.3 透明归档，§8 为 PostgreSQL 多实例/RLS 与供应链签名/SBOM）
- `evidence/sbom.cdx.json`：CycloneDX 1.5 SBOM（160 组件：17 本地 + 143 registry；由根 workspace 与独立 SQLite crate 的两份 `Cargo.lock` 确定性生成，含 SHA-256 校验和）
- `evidence/release_manifest_drill.json` / `release_manifest_drill.sig.json` / `release_manifest_keyring.json`：用公开测试种子 `0x6c*32` 签名的发布清单演练证据（不用于生产）
- `docs/THREAT_MODEL.md`：生产威胁模型评审（含残余风险）
- `docs/ADR-013-TRANSPARENCY-ARCHIVE.md`：透明归档 schema、Merkle 证明算法、验证状态与残余风险
- `docs/ADR-014-POSTGRES-MULTI-INSTANCE-RLS.md`：PostgreSQL 多实例存储、schema 安装、RLS 策略与残余风险
- `docs/ADR-015-SUPPLY-CHAIN.md`：SBOM、依赖策略/公告处置与发布清单签名
- P0 边界验收回归：`crates/agentrsi-conformance/tests/p0_tenant_isolation.rs`（内存 3）、`crates/agentrsi-store-sqlite/tests/p0_tenant_isolation.rs`（SQLite 3，含 v1→v2 迁移）、`crates/agentrsi-cli/tests/p0_cli_fail_closed.rs`（7，含混合输入不出 pass 与 diff 真实校验）、FIDES `tests/test_kernel_adversarial.py`（跨租户隔离 + 旧绑定缺契约版本拒绝）
- P1 回归：`crates/agentrsi-conformance/tests/p1_signed_evidence.rs`（4）、`p1_audit_coverage.rs`（2）、`crates/agentrsi-store-sqlite/tests/p1_fault_semantics.rs`（2）、`crates/agentrsi-cli/tests/p1_cli_signed_evidence.rs`（2）、FIDES `test_kernel_adversarial.py` 中签名闭环/生产签名门禁/SQLite 读取故障 3 个用例
- P1.3 透明归档回归：`crates/agentrsi-transparency` 单元测试（12：Merkle 全尺寸穷举 + 归档验证/篡改/域分离/一致性与回滚）、`crates/agentrsi-conformance/tests/p1_transparency_archive.rs`（3）、`crates/agentrsi-cli/tests/p1_cli_transparency.rs`（3）
- PostgreSQL 回归：`crates/agentrsi-store-postgres/tests/` — `pg_store_contract.rs`（7）、`pg_atomicity.rs`（4）、`pg_rls.rs`（4）、`pg_faults.rs`（3）、`pg_migration.rs`（1），共 19 passed；另 live Python PostgreSQL session smoke 1 passed
- 供应链回归：`crates/agentrsi-crypto/tests/release_manifest.rs`（3，AR-SC-01）、`golden/generate_sbom.py --check`、`golden/check_licenses.py`、cargo-deny 三项 manifest 四项检查、`golden/supply_chain_drill.py`（正例 `pass` + 三类反例）

## 6. PostgreSQL 存储（多实例与 RLS，ADR-014）

`agentrsi-store-postgres` 已并入根 workspace（`NoTls`），集成测试通过 `postgres-integration` feature 显式启用；CI 由 `postgres-store` job 在 `postgres:16` service container 上运行。本地需要可连的 PostgreSQL 16，并通过 `AGENTRSI_POSTGRES_TEST_URL` 指定 superuser 连接串；缺变量时测试直接失败而不是跳过。

```bash
# 本地最小演练（Windows，已解压 pgserver 的 pginstall；数据目录与日志在 .tools 下）
TOOLS=/c/Users/allen/Documents/kimi/Workspaces/agentRSI/.tools
PG=$TOOLS/pgtool/pgserver/pginstall/bin
"$PG/pg_ctl.exe" -D "$TOOLS/pgdata" -w -o "-h 127.0.0.1 -p 55432" -l "$TOOLS/pglog.txt" start
export AGENTRSI_POSTGRES_TEST_URL='postgresql://postgres@127.0.0.1:55432/postgres'
cargo test --manifest-path crates/agentrsi-store-postgres/Cargo.toml --features postgres-integration   # 19 passed, 0 failed
"$PG/pg_ctl.exe" -D "$TOOLS/pgdata" -m fast stop
```

- **Schema 安装**：由 schema owner/superuser 显式调用 `agentrsi_store_postgres::install_schema(&mut Client)`（幂等，含 advisory 锁、建表、RLS、`agentrsi_app` 角色与最小授权）。`PostgresEventStore::connect(url)` / `from_client` 只校验 `agentrsi_schema.version = 3`，绝不自动迁移；缺失或未知版本返回 `PostgresStoreError::Schema`。
- **角色与隔离**：运行时必须以非 superuser 角色 `agentrsi_app`（`NOLOGIN NOSUPERUSER NOBYPASSRLS`，通过 `SET ROLE` 或单独登录角色）连接；6 张租户表（streams/events/commands/decision_evidence/audit_records/snapshots）启用并强制 RLS，策略基于 `current_setting('agentrsi.tenant', true)`，未设置/空设置时读写均失败关闭。store API 每次操作在事务内设置本地租户，并在 SQL 层显式带 `tenant_id` 过滤（owner/superuser 绕过 RLS 时 Rust 层检查仍生效）。
- **审计读取**：`audit_records()` 为引擎全局列举，在 `agentrsi_app` 下按 RLS 返回空；租户审计必须使用 `audit_records_for(&TenantId)`。
- **多实例并发**：`append` 单事务内先取事务级 advisory lock（`("stream", tenant, stream_id)`，随后按 key 排序的资源锁），保证单主上多实例串行化、幂等重放与版本冲突语义与 SQLite 一致。
- **SQLite→PostgreSQL 重放迁移**：`SqliteEventStore::export_migration` 在单个读事务导出全部表（含命令收据、决策证据、审计、outbox、资源锁、快照与策略修订），`PostgresEventStore::import_migration` 在单个 PostgreSQL 事务内导入并重导出比对确定性摘要；只接受空目标，同源重跑返回 `already_migrated`，非空且不同目标返回 Conflict，任意失败回滚整个导入。PyO3 入口 `migrate_sqlite_to_postgres_json(sqlite_path, postgres_url)`；需 schema owner/superuser/BYPASSRLS，应用角色被拒绝。测试：`pg_migration`（真实 SQLite→PostgreSQL、摘要一致、幂等重跑、拒绝非空目标、强制失败回滚）。
- **未声称关闭的残余**：superuser/owner 连接绕过 RLS（部署必须用 `agentrsi_app`）；advisory lock 假设单主（热备切换为运维模型，不支持多主）；未配置 TLS（需前置 TLS 代理或扩展连接器）；`agentrsi_app` 凭证配置与轮换属部署项；PostgreSQL 数据迁移必须由 schema owner/BYPASSRLS 运行，应用角色不能执行。

## 7. 供应链验证与发布（ADR-015）

```bash
# 1) SBOM（CycloneDX 1.5，离线确定性）：生成/校验
python golden/generate_sbom.py
python golden/generate_sbom.py --check          # 与 evidence/sbom.cdx.json 逐字节一致才 pass
# 2) 许可证离线门禁（应用 deny.toml 的 [licenses] allow 列表；需已填充的 cargo registry 缓存）
python golden/check_licenses.py
# 3) cargo-deny 四项检查（CI 用 taiki-e/install-action 安装 cargo-deny；advisories 需网络拉取 RustSec）
cargo deny --manifest-path Cargo.toml check licenses bans sources advisories
cargo deny --manifest-path crates/agentrsi-store-sqlite/Cargo.toml check licenses bans sources advisories
cargo deny --manifest-path crates/agentrsi-store-postgres/Cargo.toml check licenses bans sources advisories
# 4) 发布清单签名演练（公开测试种子 0x6c*32；确定性证据）
cargo build -p agentrsi-crypto --example release_manifest
python golden/supply_chain_drill.py
git diff --exit-code -- evidence/sbom.cdx.json evidence/release_manifest_drill.json \
  evidence/release_manifest_drill.sig.json evidence/release_manifest_keyring.json
```

- 当前结果（2026-12-21，cargo-deny 0.22.3）：三份 manifest 均 `advisories ok, bans ok, licenses ok, sources ok`；`deny.toml` 仅忽略 `RUSTSEC-2026-0620`（`curve25519-dalek` AVX-512 后端数值缺陷，尚无修复版本；发布仅在 stable 工具链编译，不启用 nightly AVX-512 后端）。
- 本轮已升级并复验的依赖：`pyo3 0.22.6 → 0.29.3`（修复 RUSTSEC-2025-0020 / RUSTSEC-2026-0177，兼容 `abi3-py39`，Python 侧无需改代码）、`rusqlite 0.32.1 → 0.41.1` / `libsqlite3-sys 0.30.1 → 0.39.1`（RUSTSEC-2026-0459 / CVE-2026-119375，SQLite 3.54.1）、`postgres 0.19.9 → 0.19.15` / `tokio-postgres 0.7.12 → 0.7.19` / `postgres-protocol 0.6.8 → 0.6.13`（RUSTSEC-2026-0178/0179/0180）。MSRV 升至 1.89。
- **校验已发布的 release 文件**（tag `v*` 的 workflow 会产出以下文件）：
  ```bash
  sha256sum -c SHA256SUMS
  cargo run -q -p agentrsi-crypto --example release_manifest -- \
    verify --keyring release_keyring.json --manifest release_manifest.json \
    --signature release_manifest.sig.json
  ```
  仅当清单哈希、注册公钥与域分离 Ed25519 签名全部通过时输出 `{"status":"pass"}` 并退出 0；篡改清单 → `fail`（`sha256 mismatch`）；未注册 `key_id` → `missing_evidence`；签名翻转 → `fail`（`signature invalid`）。`release_keyring.json` 随发布发布，因此发布前须通过带外渠道固定公钥指纹。
- **本地伪造 tag 发布演练**：`git tag v0.1.0 && git push origin v0.1.0`（需先在仓库 secrets 配置 `RELEASE_SIGNING_KEY_HEX`；缺失时 workflow 显式失败，不会发布未签名产物）。
