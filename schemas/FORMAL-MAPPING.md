# Coq / TLA⁺ 定理 — Rust 测试映射

蓝图 §14.2 / RG4 出口条件。形式化模型仍负责抽象定理；Rust 测试证明实现
遵守模型约定。若模型与代码冲突，必须新增 ADR，不能静默选择其一。

| 现有资产 | 定理 | Rust 对应验证 | 测试位置 |
|---|---|---|---|
| `EventChain` T1 / 完整性 | 事件哈希链不可篡改 | L1–L4 验证、篡改黄金测试 | `agentrsi-audit::tests::verify_stream_detects_tampered_hash` |
| `EventChain` T1 | 历史哈希可复现 | v1 legacy 逐条复现 Python | `agentrsi-conformance::corpus_tests::every_legacy_hash_reproduces_python` |
| Status T2 / T3 | 派生状态单调 | 状态转移表与单调性性质 | `agentrsi-governance::tests::transition_table_matches_python` |
| Status T3 | 返工只计拒绝后重认领 | 折叠与增量一致 | `agentrsi-governance::tests::rework_loop_count_matches_python` |
| Confidence T4–T6 | 定点数边界 / round-half-even | 边界与 Python 一致 | `agentrsi-types::tests::fixed_unit_round_half_even`, `agentrsi-conformance::tests::fixed_point_bounds` |
| Well-formedness T7 | append 前后不变量 | schema / 链 / 版本校验 | `agentrsi-store::tests::competing_appends_only_one_succeeds` |
| Precondition T8 | 状态机与门禁拒绝矩阵 | 固定顺序门禁 | `agentrsi-governance::GateKeeper` 测试 |
| CRDT T9 | 交换、结合、幂等、单调、WF 保持 | join semilattice 性质 | `agentrsi-governance::crdt::tests::merge_is_commutative_associative_idempotent` |
| CRDT T9 | 旧链合并只读兼容 | 去重与排序确定性 | `agentrsi-governance::crdt::tests::legacy_ref_merge_is_commutative_idempotent_and_deterministic` |
| Consensus TLA⁺ | N_min、竞争验证与版本冲突 | 乐观并发唯一成功 | `agentrsi-store::tests::concurrent_appends_are_serialized` |
| Idempotency | 同命令同 payload 重试 | 幂等返回原收据 | `agentrsi-store::tests::duplicate_command_same_payload_is_idempotent` |
| Outbox | 重复投递不重复改变投影 | 消费者幂等 | `agentrsi-runtime::saga::tests::redelivery_is_a_noop` |
| Merkle | 奇数叶复制与 inclusion | Python 黄金向量 | `agentrsi-crypto::tests::merkle_matches_python_golden_vector` |
| Scorecard | 严格支配 | 支配矩阵 | `agentrsi-evolution::tests::strict_dominance_matches_python` |
| Approval | 审批域绑定与职责分离 | 域签名与多签去重 | `agentrsi-evolution::verify_approvals` |
| Commit–reveal | 承诺绑定防替换 | reveal 不一致即失败 | `agentrsi-evolution::tests::commit_reveal_detects_substitution` |
| Checkpoint V2 | 按流 ID 排序，无全局时钟（只读兼容） | 顺序无关摘要 | `agentrsi-evolution::tests::checkpoint_digest_is_order_independent` |
| Checkpoint V3 | 按 `(tenant, stream_id, stream_version, head_hash)` 排序 | 租户绑定且顺序无关的摘要/签名 | `agentrsi-evolution::tests::checkpoint_digest_v3_is_order_independent_for_all_permutations`、`checkpoint_v3_signatures_are_domain_separated_and_bind_tenant` |
| Saga | 跨流显式编排 | 计划稳定 / 冲突分支记录 | `agentrsi-runtime::saga::tests::*` |

## 未决边界

- 独立语义验证器（`agentrsi-audit::semantic`）是第二实现，与 writer fold 独立；
  它验证蓝图 §8.1 的状态表，不复用 governance 的 fold。
- 本地哈希链不等同不可抵赖；外部见证需按 ADR-011 部署到写入者控制之外。
- PostgreSQL 属于 R5 持续阶段，当前提供 trait 与 SQLite 参考实现。
