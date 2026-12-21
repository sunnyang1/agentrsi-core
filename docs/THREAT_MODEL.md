# AgentRSI Rust Kernel — 生产威胁模型评审

评审日期：2026-12-19；P0 独立边界复审与租户命名空间更新：2026-12-20；P1 签名闭环 / 快照 provenance / 读取故障语义复评：2026-12-20；P1.3 透明归档复评：2026-12-20；R5 PostgreSQL/RLS 与供应链签名/SBOM 复评：2026-12-21
范围：`agentrsi-core`、PyO3 迁移绑定、FIDES 权威写入切换边界、事件存储与审计工具。
方法：STRIDE + 信任边界分析；结论以可执行的门禁/测试为证据，不接受「文档声明即通过」。

## 1. 资产与信任边界

| 资产 | 说明 |
|---|---|
| A1 事件流完整性 | 事件一旦写入不可篡改；哈希链、Merkle 根与重放状态可独立复现 |
| A2 决策与写入权威 | 「是否允许」由 Rust 内核决定；权威事件由 Rust 内核构造 V2 信封并写入 Rust store，Python 只投影 |
| A3 策略锚点 | `AnchorSpec` 版本、门禁开关、必填字段与共享资源拓扑 |
| A4 签名密钥 | Ed25519 私钥；公钥仅用于验证；事件签名密钥按 `(signer, key_version)` 注册与轮换 |
| A5 租户隔离 | `TenantId` 进入命令上下文；流/head/事件/快照在存储契约层按 `(tenant, stream_id)` 键隔离，审计记录按 `(tenant, audit_id)` 隔离 |
| A6 快照可信来源 | 快照 provenance 签名绑定 `(stream_id, stream_version, head_hash)`，与事件/检查点签名域分离；`audit diff` 独立验签 |
| A7 透明度归档 | 追加式检查点日志、条目哈希链、Merkle 根与见证签名树头；`audit verify-archive` 校验包含性与只追加一致性 |
| A8 依赖与发布产物 | 两份 `Cargo.lock` 固定的 Rust 依赖（根 workspace + 独立 SQLite crate）（SBOM 含 SHA-256 校验和）；发布清单、SBOM 与二进制的 Ed25519 签名、`SHA256SUMS` 与 GitHub OIDC 构建来源证明 |

| 边界 | 入口 | 出口 | 主要风险 |
|---|---|---|---|
| TB1 | Python API / Experiment | PyO3 `KernelSession.commit` | 绕过权威决策、伪造事件字段、Python 双写 |
| TB2 | PyO3 binding | Rust `decide/fold/replay` | 类型混淆、未知 schema 静默通过 |
| TB3 | 内核 | EventStore（内存 / SQLite） | 并发覆盖、重复投递、部分写入 |
| TB4 | EventStore | 审计 CLI / JSONL 导出 | 哈希篡改、投影分叉、证据缺失 |
| TB5 | 运维人员 | CLI / 快照 / 回滚 | 误操作、版本错配、回滚到旧写者 |
| TB6 | CI / 发布流水线与依赖 | tag `v*` release workflow、crates.io 依赖、签名密钥 secret | 依赖投毒/已知漏洞、无 SBOM 的构建不一致、未签名或伪造的发布产物 |

## 2. STRIDE 分析与缓解

| 类别 | 威胁 | 缓解（代码位置 / 证据） | 残余风险 |
|---|---|---|---|
| Spoofing | Python 侧伪造 actor / tenant / event_id / payload | `KernelSession.commit` 从 Rust store 折叠 `TaskState`、执行 `decide`、生成 `event_id`/规范化 V2 信封/哈希并由 store OCC 写入；Python `_project_envelope` 只接受 `previous_event_id`/`stream_id` 与投影一致的已提交信封；`enforce_authoritative_writes` 关闭普通 Python registry 写入（`crates/agentrsi-py`, `FIDES/adl_lite/kernel_authority.py`） | 直接调用 `EventChain.append` 的内部代码仍可绕过，但那条链不是权威存储；代码评审门禁 |
| Spoofing | 绕过 governed 预检直接调用 `KernelSession` | `KernelSession.commit` / `decide_json` 接受不可变 `DecisionContextSnapshot`（schema_version、policy_revision、known_capabilities、known_parents、active_actors、resource_state）并校验版本/策略绑定；缺快照时 vocabulary/lineage/活跃 agent/资源占用四类门禁**失败关闭**（`UnknownCapability` / `ParentNotFound` / `IdentityNotActive` / `ResourceConflict`），伪造 `allowed:true` 布尔字段无效；共享资源声明绑定 store 中的版本/head，过期快照返回 `StaleDecisionContext`（`crates/agentrsi-governance`, `crates/agentrsi-py`, `FIDES/tests/test_kernel_adversarial.py`） | 生产仍需配置 `ADLRSI_KERNEL_DB` + `ADLRSI_KERNEL_KEYRING`；调用方必须提供真实注册表证据（`KernelAuthority` 自动从 attached registry 构建快照） |
| Tampering | 修改事件 payload / hash / 前序哈希 | V1/V2 规范化哈希 + 域分离；Merkle 根；`verify_jsonl` 按流分组整体验证且 `--policy` 必须与 `policy_ref` 一致，否则 `fail`/`missing_evidence`（`crates/agentrsi-audit`, `tests/test_rust_kernel_binding.py::test_verify_jsonl_binding_detects_tampering`） | 无 |
| Tampering | 重放旧事件到新流 | `expected_version` + OCC + `command_id` 幂等收据；重复不同 payload 冲突（`crates/agentrsi-store`） | 跨流重放需由上层 correlation 校验 |
| Repudiation | 决策无法追溯 | 每条命令（含拒绝）持久化 `AppendReceipt`（tenant/stream/actor/请求指纹/结果/非零 `decision_hash`/拒绝码/版本范围/真实 `recorded_at`）与决策证据；相同 `(tenant, command_id)` 重试先于版本检查返回原结果/原事件，不重复写事件/审计/Outbox（ADR-011 §1-3，`p0_command_receipt`、`p0_store_contract`、`p0_atomicity`） | 证据可追加进入透明度归档并由 `verify-archive` 校验；独立见证运营与异地镜像属运维项 |
| Information disclosure | 跨租户读取 / 导出 / 追加 | `EventStore` trait 自带 `tenant` 参数；内存 store 与 SQLite store 的流/head/事件/快照均以 `(tenant, stream_id)` 为键；`AppendRequest.tenant` 非空且必须等于每条事件 `content.tenant`（否则 `InvalidChain`）；`VerifyOptions.tenant` 过滤；SQLite 旧库打开时从 `user_version=1` 迁移为租户复合键并保留原租户。证据：`p0_tenant_isolation`（内存 `AR-TEN-01..03`、SQLite `AR-TEN-04..06` 含迁移）、FIDES `test_cross_tenant_streams_and_rejection_audits_are_isolated`；PostgreSQL `agentrsi-store-postgres` 在 6 张租户表启用并强制 RLS（策略基于 `current_setting('agentrsi.tenant', true)`），`agentrsi_app` 角色无 superuser/bypassrls，缺租户设置读写均拒绝，store API 同时在 SQL 层显式带 `tenant_id` 过滤。证据：`pg_rls_01..04`、`pg_store_contract`、`pg_faults`、`pg_migration`（19 个 PG 测试）；outbox 以 `(tenant_id, message_id)` 复合键和租约/确认 API 隔离，旧 v2 outbox 仅在租户可无歧义确定时迁移；SQLite→PostgreSQL 迁移以单个读事务导出、单个写事务导入、摘要校验与幂等重跑实现（ADR-014 §10） | 残余：superuser/owner 连接绕过 RLS（部署必须用 `agentrsi_app`）、advisory lock 假设单主、无 TLS |
| Repudiation | 跨租户同 `command_id` 拒绝审计 ID 冲突 / 证据丢失 | 拒绝审计 ID 按租户确定性命名为 `audit-{tenant}-{command_id}`，SQLite `audit_records` 主键/唯一约束带 `tenant_id`；两租户同 `command_id` 各自得到独立拒绝收据、非零 `decision_hash`、独立审计行与幂等重放（ADR-011 §8） | 已由透明归档覆盖（ADR-013）；独立见证运营仍属运维项 |
| Tampering | `audit diff` 只比较末事件哈希，重排/中间篡改被误判一致 | `audit diff` 先对整条重放流执行 `verify_stream`（L1 顺序/版本/重复 ID/前向链、L2 哈希、L4 独立语义折叠、L5 策略、full 模式签名）再比较快照 head；失败输出 `consistent:false` + `first_divergence` 且退出 1；`hash_only` 仅显式跳过签名。证据：`p0_cli_fail_closed::cli_diff_really_verifies_order_chain_hash_and_semantics` | 无 |
| Spoofing | 伪造已签名的历史事件 / 错配密钥版本 | `EnvelopeFactory` 在配置 `EventSigner` 后为每条提交事件生成 `EventSignature{signer, key_version, signature}`（域分离 Ed25519）；`KernelSession` 校验签名密钥文件与 keyring 注册公钥一致；审计按 `(signer, key_version)` 验签且不跨版本回退，缺密钥 `missing_evidence`、坏签名 `fail`；密钥轮换后旧版本历史仍按旧公钥验证。证据：`p1_signed_evidence`（AR-SIG-01..04）、`p1_cli_signed_evidence`、FIDES `test_p1_signed_commits_full_verify_and_keyring_binding` | 生产密钥托管/HSM 与轮换自动化仍属运维落地项 |
| Spoofing | 伪造/替换快照 head 或把其他流/版本的快照冒充为当前快照 | 快照 provenance 使用独立域 `SNAPSHOT_DOMAIN_V2` 且以长度前缀编码 `(stream_id, stream_version, head_hash)`；`audit diff` full 模式要求元数据与 provenance，分别拒绝 `snapshot_metadata_missing` / `snapshot_stream_mismatch` / `snapshot_version_mismatch` / `snapshot_unsigned` / `snapshot_key_missing` / `snapshot_signature_invalid` / `head_mismatch`；`hash_only` 显式报告 `not_verified_hash_only` 且仍拒绝元数据不匹配。证据：`p1_cli_signed_evidence`、`ar_sig_04_snapshot_provenance_binds_stream_version_and_head` | 透明度归档已实现（ADR-013）；防止运维者同时改快照与 keyring 仍依赖独立见证密钥与异地镜像 |
| Tampering / Repudiation | 篡改、删除、重排透明度归档条目或回滚历史树头 | 条目哈希链（`index`/`prev_entry_hash`/`entry_hash` + 规范化检查点摘要 + 长度前缀）、Merkle 根逐一重算、条目与树头双重见证验签（`(signer, key_version)`，`TRANSPARENCY_TREE_HEAD_DOMAIN_V2` 域分离）；`audit verify-archive` 对篡改/回滚/同大小异根/包含缺失返回 `fail`，缺密钥/不足法定人数返回 `missing_evidence`，未知 schema 返回 `unsupported`；可选 `--checkpoint` Merkle 包含证明与 `--prior-tree-head` 追加一致性证明。证据：`agentrsi-transparency` 单元测试（12）、`p1_transparency_archive`（3）、`p1_cli_transparency`（3） | 单一本地归档文件无法阻止运营者向不同审计者展示分叉归档；需外部时间戳/见证间 gossip 与异地镜像（运维控制）；演练见证密钥为公开测试种子 |
| Tampering | 资源占用/释放未进入审计链或读取错误被伪装为空 | 共享资源 `Claim` / 释放产生 `resource.claimed` / `resource.released` 事件先于任务事件并推进资源 head/version，独立语义折叠校验；`EventStore` 读方法返回 `Result`，损坏行/缺表/锁中毒 → `StorageUnavailable`/`Other`，PyO3 抛 `ValueError`，commit 幂等查找失败返回 `StoreError`，不静默降级为空集合或 `None`。证据：`p1_audit_coverage`、`p1_fault_semantics`、FIDES `test_p1_sqlite_read_faults_raise_in_python` | 无 |
| Tampering | 未知 schema 版本事件被当作普通哈希不匹配或通过 | `verify_stream` L1 对 `schema_version != V2` 直接返回 `unsupported`，`first_divergence.error_code = unsupported_schema_version`，full/hash_only 一致。证据：`ar_res_02_unknown_schema_version_is_unsupported_not_pass` | 无 |
| Spoofing | 旧 `.pyd` 绑定与新 Python 层错配 | `agentrsi_py.KERNEL_CONTRACT_VERSION` 由模块导出，`FIDES/adl_lite/kernel_authority.py::load_kernel()` 校验缺失/不匹配即拒绝启动；测试 `test_stale_binding_without_contract_version_is_refused` | 发布清单/SBOM 签名已覆盖 CLI 二进制与 Rust 依赖（ADR-015）；PyO3 wheel 尚未纳入签名发布清单 |
| Denial of service | 超深/超大 JSON、循环 payload | codec 输入大小、深度、字符串长度限制；未知 payload 变体返回 unsupported 而非静默通过（`crates/agentrsi-codec`, `crates/agentrsi-audit`） | 无应用层速率限制（由 runtime 配额提供） |
| Elevation of privilege | 未知 schema 被当作通过 | `UnsupportedSchema` / `MissingEvidence` 显式拒绝；CLI 对非 pass 退出非零 | 无 |
| Supply chain | 依赖被投毒 / 已知漏洞 / 构建不一致 | `Cargo.lock` 固定版本；三份 manifest 的依赖由 `deny.toml` 与 cargo-deny 0.22.3 检查（许可证白名单、`wildcards=deny`、仅 crates.io 源、RustSec advisories），`golden/check_licenses.py` 离线复算同一许可证白名单；`golden/generate_sbom.py` 从两份 lockfile 生成确定性 CycloneDX 1.5 SBOM（`evidence/sbom.cdx.json`：160 组件 = 17 本地 + 143 registry，全部 registry 组件带 SHA-256 校验和，跨 lockfile 校验和冲突即失败，CI `--check` + `git diff --exit-code`）；扫描发现的 3 组公告通过升级修复：`pyo3 0.22.6 → 0.29.3`（RUSTSEC-2025-0020、RUSTSEC-2026-0177）、`rusqlite 0.32.1 → 0.41.1` / `libsqlite3-sys 0.30.1 → 0.39.1`（RUSTSEC-2026-0459 / CVE-2026-119375，SQLite 3.54.1）、`postgres 0.19.9 → 0.19.15` / `tokio-postgres 0.7.12 → 0.7.19` / `postgres-protocol 0.6.8 → 0.6.13`（RUSTSEC-2026-0178/0179/0180）；MSRV 1.89、PyO3 `abi3-py39`。证据：三份 manifest `cargo deny check licenses bans sources advisories` 全通过、`golden/check_licenses.py` pass、`generate_sbom.py --check` pass | `RUSTSEC-2026-0620`（`curve25519-dalek` AVX-512 后端）尚无修复版本，在 `deny.toml` 中有理由忽略（仅 nightly AVX-512 构建受影响，发布用 stable 工具链）；改用 nightly/AVX-512 构建将失效；SBOM 目前只覆盖 Rust crate，不含 PyO3 wheel、OS 基础镜像与 Python 开发工具 |
| Tampering / Repudiation | 发布产物或发布清单被替换/伪造、无来源证明 | `agentrsi-crypto::release_manifest` 在独立域 `RELEASE_MANIFEST_DOMAIN_V1 = AgentRSI/release-manifest/v1\0` 下对清单原始字节做 Ed25519 签名，记录绑定 `key_id`/`public_key_hex`/`manifest_sha256`；严格解析（未知字段、大小写十六进制、域/schema/算法不符、重复 key id 均拒绝）；未注册 key id → `missing_evidence`，公钥/哈希/签名不符 → `fail`；release workflow（tag `v*`）生成 `SHA256SUMS`、`release_manifest.json`、签名与公钥环，缺 `RELEASE_SIGNING_KEY_HEX` 时失败关闭，并对二进制/清单/SBOM 生成 `actions/attest-build-provenance@v2` GitHub OIDC 构建来源证明。证据：`ar_sc_01_*`（3 个 Rust 对抗测试）、`golden/supply_chain_drill.py`（有效清单 pass、篡改清单 fail、未注册 key 为 missing_evidence、翻转签名 fail） | 发布签名密钥存于仓库 secret 而非 HSM，轮换为手动（`release-1`）；`release_keyring.json` 随发布发布，消费者必须带外固定公钥指纹；release workflow 尚未在真实 tag 上执行过（仅本地确定性演练与静态定义）；SBOM/发布清单未覆盖 PyO3 wheel；GitHub OIDC 证明依赖 GitHub 信任根，发布摘要尚未写入透明归档 |

## 3. 关键安全不变量

1. **单写者。** 切换后只有 Rust `KernelSession` 接受并提交权威写入：它从自身 store 折叠状态、决策、生成信封、原子 append；Python 仅投影已提交信封，无法自行写入权威流。证据：`test_kernel_authority_cutover.py`（拒绝无 commit 的写入、内核拒绝后投影不变、`ADLRSI_KERNEL_AUTHORITATIVE=1` 关闭普通 registry）。
2. **无静默降级。** binding 缺失、JSON 非法、schema 未知均失败。证据：binding 测试与 `decide_json` 错误路径。
3. **无隐式格式迁移。** V1 事件只读验证，V2 事件独立域分离哈希；两者互不覆盖。
4. **审计独立于写入。** `agentrsi-audit` 自带独立语义 fold，不复用 writer 状态类型。
5. **一切可复现。** 决策哈希 + 事件哈希 + Merkle 根 + 重放状态均可由 CLI 独立验证。

## 4. 评审结论

- RG5 威胁模型评审：**完成**（本文件，含 STRIDE 全类覆盖、缓解映射、残余风险清单）。
- 生产配置门禁：`ADLRSI_KERNEL_AUTHORITATIVE=1` 时缺 SQLite db、keyring 文件、签名密钥文件（`ADLRSI_KERNEL_SIGNING_KEY`）或 binding，或 `session.signing_enabled()` 为假，均启动失败；普通 Python registry 保持关闭（`single_writer`）；快照缺失/版本或策略不匹配/过期资源快照一律失败关闭；Python `verify_jsonl` 在生产模式下拒绝 `hash_only`。证据：`test_kernel_adversarial.py`、`p0_governance_parity`、`p0_store_contract`、`p1_signed_evidence`。
- 残余项（上线前变更单跟踪）：PostgreSQL 多实例存储与行级权限已实现（ADR-014，19 个测试通过；含 SQLite→PostgreSQL 重放迁移原子/幂等/回滚验证），但生产运维项未关闭：`agentrsi_app` 凭证配置与轮换、禁止 superuser/owner 连接、单主/热备切换演练、TLS 终止代理；外部透明归档已实现（ADR-013），但独立见证密钥托管、异地镜像/见证间 gossip 与轮换自动化仍属运维落地项；供应链已实现 SBOM、许可证/禁用/来源/公告门禁与签名发布清单（ADR-015），但发布密钥 HSM 托管与轮换、真实 tag 首次发布演练、PyO3 wheel 与 OS 包纳入 SBOM、`RUSTSEC-2026-0620` 待上游修复均未声称关闭。上述不影响 SQLite 单写部署的当前正确性门槛。
- P0 独立边界复审（2026-12-20）：此前 4 个验收探针（跨租户流隔离、跨租户拒绝审计 ID、CLI 混合输入提前打印 pass、`audit diff` 非真实重放校验）已全部修复并固化为内存/SQLite/CLI/Python 回归测试；租户隔离与 `audit diff` 完整性现由存储契约与 CLI 层强制，不再只依赖调用方或末哈希比较。原有 P0 套件与本轮独立边界探针分开记录（README §4.5、`evidence/FAILOVER_DRILL.md` §5）。
- P1 闭环（2026-12-20）：新提交事件由 `EventSigner` 真实签名并按 `(signer, key_version)` 验签；快照 provenance 独立域绑定元数据并由 `audit diff` 强制校验；`EventStore` 读取故障显式报错；资源占用/释放进入审计覆盖；未知 schema 明确 `unsupported`。回归见 `p1_signed_evidence`、`p1_audit_coverage`、`p1_fault_semantics`、`p1_cli_signed_evidence` 与 FIDES 3 个 P1 用例（`evidence/FAILOVER_DRILL.md` §6）。P1.3 完成外部透明归档（ADR-013，§7）；截至该轮 PostgreSQL 多实例与供应链签名仍未实施。
- R5 复评（2026-12-21）：PostgreSQL 多实例存储与 RLS 落地（ADR-014，`agentrsi-store-postgres` 15 passed：契约/原子性/多实例/RLS/故障语义）；供应链门禁落地（ADR-015：CycloneDX SBOM 160 组件、三份 manifest cargo-deny 四项检查通过、通过依赖升级修复三组公告、`curve25519-dalek` 公告有理由忽略、发布清单签名及 3 个正反演练证据）。本地门禁合计 Rust 126 / SQLite 19 / PostgreSQL 15 / Python 98（7 skipped）；证据 `evidence/FAILOVER_DRILL.md` §8。发布密钥托管与真实 tag 发布、PostgreSQL 生产运维配置仍为残余项，不声明已关闭。
- 评审复验方式：执行 `docs/RUNBOOKS.md` 的全部命令，并运行 `cargo clippy -- -D warnings` 与全量 pytest。
