# AgentRSI Rust Kernel — 生产威胁模型评审

评审日期：2026-12-19
范围：`agentrsi-core`、PyO3 迁移绑定、FIDES 权威写入切换边界、事件存储与审计工具。
方法：STRIDE + 信任边界分析；结论以可执行的门禁/测试为证据，不接受「文档声明即通过」。

## 1. 资产与信任边界

| 资产 | 说明 |
|---|---|
| A1 事件流完整性 | 事件一旦写入不可篡改；哈希链、Merkle 根与重放状态可独立复现 |
| A2 决策与写入权威 | 「是否允许」由 Rust 内核决定；权威事件由 Rust 内核构造 V2 信封并写入 Rust store，Python 只投影 |
| A3 策略锚点 | `AnchorSpec` 版本、门禁开关、必填字段与共享资源拓扑 |
| A4 签名密钥 | Ed25519 私钥；公钥仅用于验证 |
| A5 租户隔离 | `TenantId` 参与命令上下文与存储过滤 |

| 边界 | 入口 | 出口 | 主要风险 |
|---|---|---|---|
| TB1 | Python API / Experiment | PyO3 `KernelSession.commit` | 绕过权威决策、伪造事件字段、Python 双写 |
| TB2 | PyO3 binding | Rust `decide/fold/replay` | 类型混淆、未知 schema 静默通过 |
| TB3 | 内核 | EventStore（内存 / SQLite） | 并发覆盖、重复投递、部分写入 |
| TB4 | EventStore | 审计 CLI / JSONL 导出 | 哈希篡改、投影分叉、证据缺失 |
| TB5 | 运维人员 | CLI / 快照 / 回滚 | 误操作、版本错配、回滚到旧写者 |

## 2. STRIDE 分析与缓解

| 类别 | 威胁 | 缓解（代码位置 / 证据） | 残余风险 |
|---|---|---|---|
| Spoofing | Python 侧伪造 actor / tenant / event_id / payload | `KernelSession.commit` 从 Rust store 折叠 `TaskState`、执行 `decide`、生成 `event_id`/规范化 V2 信封/哈希并由 store OCC 写入；Python `_project_envelope` 只接受 `previous_event_id`/`stream_id` 与投影一致的已提交信封；`enforce_authoritative_writes` 关闭普通 Python registry 写入（`crates/agentrsi-py`, `FIDES/adl_lite/kernel_authority.py`） | 直接调用 `EventChain.append` 的内部代码仍可绕过，但那条链不是权威存储；代码评审门禁 |
| Spoofing | 绕过 governed 预检直接调用 `KernelSession` | `TaskState.decide` 现从自身状态折叠 rework 计数并校验 submit 持有人/validator 非提交人；但 vocabulary/lineage/活跃 agent/资源占用四类门禁需要外部注册表与资源流，`TaskState` 未注入时退化为 pass | **残余风险**：生产必须经 `KernelBackedGovernedTaskRegistry`（Python 预检先拒绝）或后续为 KernelSession 注入注册表/资源流；直接裸调 `KernelSession` 不视为完整治理入口 |
| Tampering | 修改事件 payload / hash / 前序哈希 | V1/V2 规范化哈希 + 域分离；Merkle 根；`verify_jsonl` 按流分组整体验证且 `--policy` 必须与 `policy_ref` 一致，否则 `fail`/`missing_evidence`（`crates/agentrsi-audit`, `tests/test_rust_kernel_binding.py::test_verify_jsonl_binding_detects_tampering`） | 无 |
| Tampering | 重放旧事件到新流 | `expected_version` + OCC + `command_id` 幂等收据；重复不同 payload 冲突（`crates/agentrsi-store`） | 跨流重放需由上层 correlation 校验 |
| Repudiation | 决策无法追溯 | 每个权威写入返回 `decision_hash`、receipt、V2 信封；Rust store 记录 audit/outbox；可选 `ADLRSI_KERNEL_JOURNAL` 追加日志可重放出同一 store 与投影（`KernelAuthority.commit/rebuild_projection`） | 需外部见证服务长期存档（RG5 持续项） |
| Information disclosure | 跨租户读取 / 导出 | `TenantId` 进入命令上下文；`VerifyOptions.tenant` 过滤；SQLite 表按 tenant 维度存储 | PostgreSQL 行级权限尚未实现 |
| Denial of service | 超深/超大 JSON、循环 payload | codec 输入大小、深度、字符串长度限制；未知 payload 变体返回 unsupported 而非静默通过（`crates/agentrsi-codec`, `crates/agentrsi-audit`） | 无应用层速率限制（由 runtime 配额提供） |
| Elevation of privilege | 未知 schema 被当作通过 | `UnsupportedSchema` / `MissingEvidence` 显式拒绝；CLI 对非 pass 退出非零 | 无 |
| Supply chain | 依赖被投毒 / 构建不一致 | `Cargo.lock` 固定版本；CI 跨平台（ubuntu/windows）；`fmt`/`clippy -D warnings`/全量测试门禁 | 未接入签名发布与 SBOM（RG5 持续项） |

## 3. 关键安全不变量

1. **单写者。** 切换后只有 Rust `KernelSession` 接受并提交权威写入：它从自身 store 折叠状态、决策、生成信封、原子 append；Python 仅投影已提交信封，无法自行写入权威流。证据：`test_kernel_authority_cutover.py`（拒绝无 commit 的写入、内核拒绝后投影不变、`ADLRSI_KERNEL_AUTHORITATIVE=1` 关闭普通 registry）。
2. **无静默降级。** binding 缺失、JSON 非法、schema 未知均失败。证据：binding 测试与 `decide_json` 错误路径。
3. **无隐式格式迁移。** V1 事件只读验证，V2 事件独立域分离哈希；两者互不覆盖。
4. **审计独立于写入。** `agentrsi-audit` 自带独立语义 fold，不复用 writer 状态类型。
5. **一切可复现。** 决策哈希 + 事件哈希 + Merkle 根 + 重放状态均可由 CLI 独立验证。

## 4. 评审结论

- RG5 威胁模型评审：**完成**（本文件，含 STRIDE 全类覆盖、缓解映射、残余风险清单）。
- 阻塞生产的残余项：外部见证存档、PostgreSQL 行级权限、SBOM/签名发布（均属持续阶段）；以及「裸调 `KernelSession` 时 vocabulary/lineage/活跃 agent/资源占用四类门禁缺少注册表注入」——生产入口必须走 governed registry 预检，或补齐注册表注入后再开放裸调。上述不影响 SQLite 单写部署的当前正确性门槛，但上线前需作为变更单跟踪。
- 评审复验方式：执行 `docs/RUNBOOKS.md` 的全部命令，并运行 `cargo clippy -- -D warnings` 与全量 pytest。
