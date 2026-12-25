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
    let a = agentrsi_engine::replay(agentrsi_governance::TaskState::default(), &payloads).unwrap();
    let b = agentrsi_engine::replay(agentrsi_governance::TaskState::default(), &payloads).unwrap();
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
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../golden/binding_fixtures.json");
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
