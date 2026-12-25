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
mod tests;
