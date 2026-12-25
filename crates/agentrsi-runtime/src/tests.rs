use super::*;
use agentrsi_types::*;

fn context() -> CommandContext {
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

#[test]
fn envelope_factory_builds_verifiable_hash() {
    let factory = EnvelopeFactory::new("evt");
    let ctx = context();
    let stream = StreamId::task("t1");
    let payload = EventPayload::TaskCreated(TaskCreatedV1 {
        objective: "x".into(),
        required_capabilities: vec![],
        parent_task_id: None,
        priority: 0,
        scope: "public".into(),
        tenant: None,
        input_ref: None,
        db_ref: None,
    });
    let envelope = factory
        .build(&ctx, &stream, StreamVersion(1), None, None, payload)
        .unwrap();
    assert_eq!(agentrsi_crypto::verify_event_hash(&envelope), Ok(()));
}

#[test]
fn request_hash_is_explicit_result() {
    let value = serde_json::json!({"a": 1});
    let first = request_hash(&value).unwrap();
    let second = request_hash(&value).unwrap();
    assert_eq!(first, second);
    assert_ne!(first, Hash256::ZERO);
}
