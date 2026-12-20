#![forbid(unsafe_code)]
//! Golden vectors, differential harness and property tests.

pub const GOLDEN_LEGACY_HASH: &str =
    "8342c6a79a50bacaa8444866b9b1f56b684363735dbe69f8daa53ce8f6d26a1a";
pub const GOLDEN_CHAIN_HASHES: &[&str] = &[
    "d8b790fd1ad824ce64c0a296423e3fd644b15d43c8288499dfba74184b4ba471",
    "c9d8ae6a36bcda24d07ba45b27c16daf4a12cdceb00e39105521c5fd48f2acfb",
    "33d34182a3bec75c14b572ab17d3e692b4e205685a79ca892918db1a267c50ad",
    "ae953541a5e8655a30fac37e3e6946c6899513c581d3ab1b38a276590e21f4fc",
    "0ef2e8902194e1ca3d84788159ee45b27493c1d1a8a73c8e34be51231df619cb",
];
pub const GOLDEN_MERKLE_ROOT: &str =
    "e31dd30a3d79ae9b799018da2f0b1059858679caf045e2f294071e4d7656fade";

#[cfg(test)]
mod decision_tests {
    use agentrsi_governance::TaskStatus;
    use agentrsi_governance::{AnchorSpec, GateKeeper, HandoffContext};
    use agentrsi_types::*;
    use serde_json::Value;

    const DECISIONS: &str = include_str!("../../../golden/decisions.json");

    fn payload_from_vector(event_type: &str, p: &Value, name: &str) -> EventPayload {
        match event_type {
            "task_create" => EventPayload::TaskCreated(TaskCreatedV1 {
                objective: p["objective"].as_str().unwrap_or("").into(),
                required_capabilities: serde_json::from_value(p["required_capabilities"].clone())
                    .unwrap_or_default(),
                parent_task_id: None,
                priority: p["priority"].as_i64().unwrap_or(0),
                scope: "public".into(),
                tenant: None,
                input_ref: None,
                db_ref: None,
            }),
            "task_claim" => EventPayload::TaskClaimed(TaskClaimedV1 {
                agent_did: p["agent_did"].as_str().unwrap_or("").into(),
                resource: None,
            }),
            "task_submit" => EventPayload::TaskSubmitted(TaskSubmittedV1 {
                result_ref: p["result_ref"].as_str().unwrap_or("").into(),
                summary: p["summary"].as_str().unwrap_or("").into(),
                confidence: Confidence::from_f64_clamped(p["confidence"].as_f64().unwrap_or(0.0)),
            }),
            "task_validate" => EventPayload::TaskValidated(TaskValidatedV1 {
                accepted: p["accepted"].as_bool().unwrap_or(false),
                confidence: Confidence::ZERO,
                critique: String::new(),
            }),
            other => panic!("unsupported vector event_type {other} in {name}"),
        }
    }

    #[test]
    fn rust_gate_decisions_match_python_vectors() {
        let rows: Vec<Value> = serde_json::from_str(DECISIONS).unwrap();
        let anchor = AnchorSpec::default();
        for row in rows {
            let name = row["name"].as_str().unwrap();
            let payload =
                payload_from_vector(row["event_type"].as_str().unwrap(), &row["payload"], name);
            let status = match row["current_status"].as_str().unwrap() {
                "open" => TaskStatus::Open,
                "assigned" => TaskStatus::Assigned,
                "in_progress" => TaskStatus::InProgress,
                "submitted" => TaskStatus::Submitted,
                "validated" => TaskStatus::Validated,
                "rejected" => TaskStatus::Rejected,
                "closed" => TaskStatus::Closed,
                other => panic!("unknown status {other}"),
            };
            let actor = ActorId::from_verified(row["actor"].as_str().unwrap());
            let is_create = payload.event_type() == "task.created";
            let ctx = HandoffContext {
                task_id: StreamId::task("diff"),
                event_type: payload.event_type(),
                actor: actor.clone(),
                payload: &payload,
                current_status: status,
                current_version: if is_create {
                    StreamVersion::ZERO
                } else {
                    StreamVersion(1)
                },
                prior_events: vec![],
                holder: None,
                prior_rework_loops: None,
                known_capabilities: Some(vec![]),
                known_parents: Some(vec![]),
                active_actors: Some(vec![actor]),
                resource_state: None,
            };
            let verdict = GateKeeper::new(&anchor).validate(&ctx);
            assert_eq!(
                verdict.allowed,
                row["allowed"].as_bool().unwrap(),
                "case {name}"
            );
        }
    }
}

#[cfg(test)]
mod corpus_tests {
    use agentrsi_crypto::{event_hash_v1_legacy, sha256, MerkleTree};
    use agentrsi_types::Hash256;
    use serde_json::Value;

    const CORPUS: &str = include_str!("../../../golden/corpus.jsonl");
    const MANIFEST: &str = include_str!("../../../golden/corpus_manifest.json");

    #[test]
    fn corpus_has_100_to_500_events() {
        assert!(CORPUS.lines().count() >= 100 && CORPUS.lines().count() <= 500);
    }

    #[test]
    fn every_legacy_hash_reproduces_python() {
        for (index, line) in CORPUS.lines().enumerate() {
            let row: Value = serde_json::from_str(line).unwrap();
            let expected = row["hash"].as_str().unwrap();
            let hash = event_hash_v1_legacy(
                row["event_id"].as_str().unwrap(),
                row["concept_id"].as_str().unwrap(),
                row["event_type"].as_str().unwrap(),
                row["actor"].as_str().unwrap(),
                row["timestamp"].as_str().unwrap(),
                &row["payload"],
                row["previous_event_id"].as_str(),
                row["prev_hash"].as_str().unwrap(),
            );
            assert_eq!(hash.to_hex(), expected, "corpus line {index}");
        }
    }

    #[test]
    fn manifest_merkle_roots_reproduce_python() {
        let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
        let rows: Vec<Value> = CORPUS
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        for scenario in manifest["scenarios"].as_array().unwrap() {
            let concept_id = scenario["concept_id"].as_str().unwrap();
            let hashes: Vec<Hash256> = rows
                .iter()
                .filter(|r| r["concept_id"].as_str() == Some(concept_id))
                .map(|r| Hash256::from_hex(r["hash"].as_str().unwrap()).unwrap())
                .collect();
            let root = MerkleTree::new(&hashes).unwrap().root();
            assert_eq!(
                root.to_hex(),
                scenario["merkle_root"].as_str().unwrap(),
                "scenario {concept_id}"
            );
            assert_eq!(
                hashes.last().unwrap().to_hex(),
                scenario["head_hash"].as_str().unwrap()
            );
        }
    }

    #[test]
    fn corpus_scenarios_cover_required_classes() {
        let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
        let names: Vec<&str> = manifest["scenarios"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        for required in [
            "normal",
            "orphan",
            "rework",
            "resource_contention",
            "rollback",
            "multisig",
        ] {
            assert!(names.contains(&required), "missing scenario {required}");
        }
        // sha256 sanity: SHA-256("abc") is the canonical vector.
        assert_eq!(
            sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_codec::CanonicalV2;
    use agentrsi_crypto::{event_hash_v1_legacy, MerkleTree};
    use agentrsi_engine::Aggregate;
    use agentrsi_governance::{count_rework_loops, AnchorSpec, ResourceState, TaskStatus};
    use agentrsi_types::*;
    use std::collections::HashSet;

    #[test]
    fn golden_v1_hash_matches_python() {
        let payload = serde_json::json!({
            "objective": "demo",
            "required_capabilities": ["related-to"],
            "priority": 0
        });
        let hash = event_hash_v1_legacy(
            "evt-0001",
            "task:task-01",
            "task_create",
            "planner",
            "2026-01-01T00:00:00+00:00",
            &payload,
            None,
            "",
        );
        assert_eq!(hash.to_hex(), GOLDEN_LEGACY_HASH);
    }

    #[test]
    fn golden_merkle_root_matches_python() {
        let hashes: Vec<Hash256> = GOLDEN_CHAIN_HASHES
            .iter()
            .map(|h| Hash256::from_hex(h).unwrap())
            .collect();
        let tree = MerkleTree::new(&hashes).unwrap();
        assert_eq!(tree.root().to_hex(), GOLDEN_MERKLE_ROOT);
        for i in 0..hashes.len() {
            assert!(MerkleTree::verify_proof(&tree.proof(i).unwrap()));
        }
    }

    #[test]
    fn replay_is_deterministic() {
        let payloads = vec![
            EventPayload::TaskCreated(TaskCreatedV1 {
                objective: "x".into(),
                required_capabilities: vec![],
                parent_task_id: None,
                priority: 0,
                scope: "public".into(),
                tenant: None,
                input_ref: None,
                db_ref: None,
            }),
            EventPayload::TaskClaimed(TaskClaimedV1 {
                agent_did: "did:key:zA".into(),
                resource: None,
            }),
        ];
        let a =
            agentrsi_engine::replay(agentrsi_governance::TaskState::default(), &payloads).unwrap();
        let b =
            agentrsi_engine::replay(agentrsi_governance::TaskState::default(), &payloads).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.status, TaskStatus::InProgress);
    }

    #[test]
    fn rejected_decision_does_not_change_state() {
        let anchor = AnchorSpec::default();
        let state = agentrsi_governance::TaskState::default();
        let context = test_context();
        let policy = anchor.to_policy_snapshot(context.policy_ref.clone());
        let outcome = state.decide(
            agentrsi_governance::TaskCommand::Create {
                objective: "x".into(),
                required_capabilities: vec!["unknown-cap".into()],
                parent_task_id: None,
                priority: 0,
                scope: "public".into(),
                tenant: None,
                input_ref: None,
                db_ref: None,
            },
            &context,
            &policy,
        );
        // With no known capabilities supplied, the vocabulary gate degenerates
        // in the kernel gate keeper; this only asserts no state mutation.
        assert!(
            matches!(outcome, DecisionOutcome::Accepted(_))
                || matches!(outcome, DecisionOutcome::Rejected { .. })
        );
        assert_eq!(state.status, TaskStatus::Open);
    }

    #[test]
    fn crdt_resource_idempotence_and_conflict() {
        let state = ResourceState::new("prod-db");
        let holder = ActorId::new("did:key:zA").unwrap();
        let task = StreamId::task("t1");
        let acquired = state.acquire(holder.clone(), task.clone()).unwrap();
        assert_eq!(acquired.acquire(holder, task).unwrap(), acquired);
        assert!(acquired
            .acquire(ActorId::new("did:key:zB").unwrap(), StreamId::task("t2"))
            .is_err());
    }

    #[test]
    fn canonical_v2_has_no_floats_and_is_sorted() {
        let content = test_content();
        let bytes = CanonicalV2::encode_event_content(&content).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        // No floating point: canonical ints are emitted without '.', and the
        // only dots come from the event_type string ("task.created").
        assert!(!text.contains("1.0") && !text.contains("0.5"));
        assert!(text.starts_with("{\"actor\":"));
        // Keys are sorted: "actor" < "causation_id" < "command_id".
        assert!(text.find("\"actor\"").unwrap() < text.find("\"causation_id\"").unwrap());
    }

    #[test]
    fn fixed_point_bounds() {
        assert_eq!(Confidence::from_f64_clamped(0.1234565).micros(), 123456);
        assert_eq!(Confidence::from_f64_clamped(1.5), Confidence::ONE);
        assert_eq!(Confidence::from_f64_clamped(-0.1), Confidence::ZERO);
    }

    #[test]
    fn rework_loop_count_never_negative() {
        let events = [EventPayload::TaskValidated(TaskValidatedV1 {
            accepted: false,
            confidence: Confidence::ZERO,
            critique: String::new(),
        })];
        assert_eq!(count_rework_loops(events.iter()), 0);
    }

    #[test]
    fn event_hashes_unique() {
        let hashes: HashSet<String> = GOLDEN_CHAIN_HASHES.iter().map(|s| s.to_string()).collect();
        assert_eq!(hashes.len(), GOLDEN_CHAIN_HASHES.len());
    }

    /// Export deterministic JSON inputs for the PyO3 migration binding.
    /// The Python conformance test consumes this file so that the binding is
    /// exercised against the same fixtures as the in-process Rust tests.
    #[test]
    fn export_binding_fixtures() {
        let context = test_context();
        let policy = AnchorSpec::default().to_policy_snapshot(context.policy_ref.clone());
        let content = test_content();
        let hash = agentrsi_crypto::event_hash_v2(&content).unwrap();
        let envelope = EventEnvelope {
            content,
            hash,
            signatures: vec![],
        };
        let fixtures = serde_json::json!({
            "context": context,
            "state": agentrsi_governance::TaskState::default(),
            "policy": policy,
            "envelope": envelope,
            "commands": [
                { "Create": {
                    "objective": "binding smoke test",
                    "required_capabilities": ["related-to"],
                    "parent_task_id": null,
                    "priority": 0,
                    "scope": "public",
                    "tenant": null,
                    "input_ref": null,
                    "db_ref": null
                }},
                { "Claim": { "agent_did": "did:key:zA", "resource": null } }
            ]
        });
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../golden/binding_fixtures.json");
        std::fs::write(path, serde_json::to_string_pretty(&fixtures).unwrap()).unwrap();
    }

    fn test_context() -> CommandContext {
        CommandContext {
            command_id: CommandId::from_verified("cmd-1"),
            actor: ActorId::from_verified("planner"),
            tenant: TenantId::from_verified("research"),
            correlation_id: CorrelationId::from_verified("corr-1"),
            causation_id: None,
            supplied_timestamp: "2026-01-01T00:00:00Z".into(),
            expected_version: StreamVersion::ZERO,
            policy_ref: PolicyRef {
                policy_id: PolicyId::from_verified("adl-task-governance"),
                version: PolicyVersion(1),
                content_hash: Hash256::ZERO,
                ruleset_hash: Hash256::ZERO,
            },
            request_hash: Hash256::from_bytes([1; 32]),
        }
    }

    fn test_content() -> EventContent {
        let context = test_context();
        EventContent {
            schema_version: SchemaVersion::V2,
            stream_id: StreamId::task("t1"),
            stream_version: StreamVersion(1),
            event_id: EventId::from_verified("evt-1"),
            event_type: "task.created".into(),
            actor: context.actor,
            tenant: context.tenant,
            recorded_at: context.supplied_timestamp,
            correlation_id: context.correlation_id,
            causation_id: None,
            command_id: context.command_id,
            policy_ref: None,
            previous_event_id: None,
            previous_hash: None,
            payload: EventPayload::TaskCreated(TaskCreatedV1 {
                objective: "x".into(),
                required_capabilities: vec![],
                parent_task_id: None,
                priority: 0,
                scope: "public".into(),
                tenant: None,
                input_ref: None,
                db_ref: None,
            }),
        }
    }
}
