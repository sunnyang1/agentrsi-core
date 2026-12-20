//! P0-01 command receipt / idempotency adversarial regression tests.
//! AR-ID-01 .. AR-ID-07 (ADR-011 §1-3).

use agentrsi_engine::Aggregate;
use agentrsi_governance::{AnchorSpec, TaskCommand, TaskState};
use agentrsi_runtime::{
    execute_command_on_stream, execute_on_stream, CommandResult, EnvelopeFactory, RuntimeError,
};
use agentrsi_store::{EventStore, InMemoryEventStore};
use agentrsi_types::ResourceRef;
use agentrsi_types::*;

fn policy_ref(version: u64) -> PolicyRef {
    PolicyRef {
        policy_id: PolicyId::from_verified("adl-task-governance"),
        version: PolicyVersion(version),
        content_hash: Hash256::from_bytes([1; 32]),
        ruleset_hash: Hash256::ZERO,
    }
}

fn policy_with_ref(reference: PolicyRef) -> PolicySnapshot {
    let anchor = AnchorSpec {
        enforce_identity: false,
        enforce_lineage: false,
        enforce_circuit_breaker: false,
        shared_resources: vec![],
        ..Default::default()
    };
    anchor.to_policy_snapshot(reference)
}

fn policy() -> PolicySnapshot {
    policy_with_ref(policy_ref(1))
}

fn context(
    command_id: &str,
    actor: &str,
    tenant: &str,
    expected_version: u64,
    reference: PolicyRef,
) -> CommandContext {
    CommandContext {
        command_id: CommandId::from_verified(command_id),
        actor: ActorId::from_verified(actor),
        tenant: TenantId::from_verified(tenant),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        supplied_timestamp: "2026-01-01T00:00:00Z".into(),
        expected_version: StreamVersion(expected_version),
        policy_ref: reference,
        request_hash: Hash256::ZERO,
    }
}

fn create_cmd(objective: &str) -> TaskCommand {
    TaskCommand::Create {
        objective: objective.into(),
        required_capabilities: vec![],
        parent_task_id: None,
        priority: 0,
        scope: "public".into(),
        tenant: None,
        input_ref: None,
        db_ref: None,
    }
}

fn claim_cmd() -> TaskCommand {
    TaskCommand::Claim {
        agent_did: "worker".into(),
        resource: None,
    }
}

fn submit_cmd() -> TaskCommand {
    TaskCommand::Submit {
        result_ref: "result:1".into(),
        summary: "ok".into(),
        confidence: Confidence::ZERO,
    }
}

fn validate_cmd() -> TaskCommand {
    TaskCommand::Validate {
        accepted: true,
        confidence: Confidence::ZERO,
        critique: String::new(),
    }
}

fn replay_state(store: &InMemoryEventStore, stream: &StreamId) -> TaskState {
    let events = store
        .read_stream(
            &TenantId::from_verified("research"),
            stream,
            StreamVersion::ZERO,
            usize::MAX,
        )
        .unwrap();
    let mut state = TaskState {
        stream_id: stream.clone(),
        ..TaskState::default()
    };
    for event in &events {
        state = state.fold(&event.content.payload).unwrap();
    }
    state.version = events
        .last()
        .map(|e| e.stream_version())
        .unwrap_or(StreamVersion::ZERO);
    state.head_hash = events.last().map(|e| e.hash).unwrap_or(Hash256::ZERO);
    state
}

fn factory(stream: &StreamId) -> EnvelopeFactory {
    EnvelopeFactory::new(format!("evt-{}", stream.as_str().replace(':', "-")))
}

fn exec(
    store: &InMemoryEventStore,
    stream: &StreamId,
    command: TaskCommand,
    ctx: &CommandContext,
    policy: &PolicySnapshot,
) -> Result<CommandResult<TaskState>, RuntimeError> {
    let state = replay_state(store, stream);
    execute_command_on_stream(
        &state,
        stream,
        command,
        ctx,
        policy,
        store,
        &factory(stream),
    )
}

fn accepted(result: Result<CommandResult<TaskState>, RuntimeError>) -> CommandResult<TaskState> {
    let result = result.expect("expected accepted result");
    assert_eq!(
        result.outcome,
        CommandOutcome::Accepted,
        "result rejected: {:?}",
        result.rejection
    );
    result
}

#[test]
fn ar_id_01_retry_after_state_advance_returns_original_receipt_and_events() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("id-01");
    let p = policy();
    let c1 = context("cmd-create", "planner", "research", 0, policy_ref(1));
    let first = accepted(exec(&store, &stream, create_cmd("first"), &c1, &p));
    assert_eq!(first.receipt.version, StreamVersion(1));
    assert!(!first.receipt.replay_from_cache);
    assert_eq!(first.events.len(), 1);
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        1
    );
    assert_eq!(store.outbox().unwrap().len(), 1);

    let c2 = context("cmd-claim", "worker", "research", 1, policy_ref(1));
    let second = accepted(exec(&store, &stream, claim_cmd(), &c2, &p));
    assert_eq!(second.receipt.version, StreamVersion(2));
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        2
    );
    assert_eq!(store.outbox().unwrap().len(), 2);

    // The stream has advanced to v2, but the original v0 context still
    // replays the recorded v1 result instead of returning VersionConflict.
    let retry = accepted(exec(&store, &stream, create_cmd("first"), &c1, &p));
    assert!(retry.receipt.replay_from_cache);
    assert_eq!(retry.receipt.version, StreamVersion(1));
    assert_eq!(retry.decision_hash, first.decision_hash);
    assert_eq!(retry.events, first.events);
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        2,
        "replay must not write events"
    );
    assert_eq!(
        store.outbox().unwrap().len(),
        2,
        "replay must not write outbox rows"
    );
    assert_eq!(store.audit_records().unwrap().len(), 0);

    // execute_on_stream shares the same receipt semantics.
    let receipt = execute_on_stream(
        &replay_state(&store, &stream),
        &stream,
        create_cmd("first"),
        &c1,
        &p,
        &store,
        &factory(&stream),
    )
    .expect("accepted retry returns the original receipt");
    assert!(receipt.replay_from_cache);
    assert_eq!(receipt.version, StreamVersion(1));
    assert_eq!(receipt.decision_hash, first.decision_hash);
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        2
    );
}

#[test]
fn ar_id_02_different_payload_stream_actor_tenant_or_policy_is_rejected() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("id-02a");
    let p = policy();
    let c1 = context("cmd-1", "planner", "research", 0, policy_ref(1));
    accepted(exec(&store, &stream, create_cmd("first"), &c1, &p));
    let events_before = store.stream_len(&TenantId::from_verified("research"), &stream);
    let outbox_before = store.outbox().unwrap().len();

    // Different payload, same tenant+command id.
    let err = exec(&store, &stream, create_cmd("other"), &c1, &p).unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::Append(AppendError::DuplicateCommandDifferentPayload)
    ));

    // Different actor.
    let c_actor = context("cmd-1", "other-actor", "research", 0, policy_ref(1));
    let err = exec(&store, &stream, create_cmd("first"), &c_actor, &p).unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::Append(AppendError::DuplicateCommandDifferentPayload)
    ));

    // Different target stream.
    let other_stream = StreamId::task("id-02b");
    let err = exec(&store, &other_stream, create_cmd("first"), &c1, &p).unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::Append(AppendError::DuplicateCommandDifferentPayload)
    ));
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &other_stream),
        0
    );

    // Different policy revision.
    let p2 = policy_with_ref(policy_ref(2));
    let c_policy = context("cmd-1", "planner", "research", 0, policy_ref(2));
    let err = exec(&store, &stream, create_cmd("first"), &c_policy, &p2).unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::Append(AppendError::DuplicateCommandDifferentPayload)
    ));

    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        events_before
    );
    assert_eq!(store.outbox().unwrap().len(), outbox_before);

    // Same command id in another tenant is a separate namespace.
    let other_tenant_stream = StreamId::task("id-02c");
    let c_tenant = context("cmd-1", "planner", "other", 0, policy_ref(1));
    let other = accepted(exec(
        &store,
        &other_tenant_stream,
        create_cmd("first"),
        &c_tenant,
        &p,
    ));
    assert_eq!(other.receipt.tenant.as_str(), "other");
    assert_eq!(
        store.stream_len(&TenantId::from_verified("other"), &other_tenant_stream),
        1
    );
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &other_tenant_stream),
        0,
        "another tenant's stream is invisible in the research namespace"
    );
    let research_record = store
        .command_record(
            &TenantId::from_verified("research"),
            &CommandId::from_verified("cmd-1"),
        )
        .unwrap()
        .unwrap();
    let other_record = store
        .command_record(
            &TenantId::from_verified("other"),
            &CommandId::from_verified("cmd-1"),
        )
        .unwrap()
        .unwrap();
    assert_ne!(research_record.stream_id, other_record.stream_id);
}

#[test]
fn ar_id_03_rejected_retry_returns_same_rejection_even_after_state_changes() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("id-03");
    let p = policy();

    // Validate at version 0 is an invalid transition -> persisted rejection.
    let rejected_ctx = context(
        "cmd-invalid-validate",
        "validator",
        "research",
        0,
        policy_ref(1),
    );
    let rejected = exec(&store, &stream, validate_cmd(), &rejected_ctx, &p).unwrap();
    assert_eq!(rejected.outcome, CommandOutcome::Rejected);
    assert!(!rejected.receipt.replay_from_cache);
    assert_eq!(rejected.events.len(), 0);
    assert_ne!(rejected.decision_hash, Hash256::ZERO);
    let rejection = rejected.rejection.clone().expect("rejection recorded");
    assert_eq!(rejection.code, RejectionCode::InvalidTransition);
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        0
    );
    assert!(store
        .head(&TenantId::from_verified("research"), &stream)
        .unwrap()
        .is_none());

    let record = store
        .command_record(
            &TenantId::from_verified("research"),
            &CommandId::from_verified("cmd-invalid-validate"),
        )
        .unwrap()
        .expect("rejected command record");
    assert_eq!(record.outcome, CommandOutcome::Rejected);
    assert_eq!(record.decision_hash, rejected.decision_hash);
    assert_ne!(record.decision_hash, Hash256::ZERO);
    assert_eq!(record.rejection, Some(rejection.clone()));
    assert_eq!(record.event_range, None);
    let evidence: serde_json::Value = serde_json::from_slice(
        &store
            .decision_evidence(
                &TenantId::from_verified("research"),
                &CommandId::from_verified("cmd-invalid-validate"),
            )
            .unwrap()
            .expect("decision evidence stored"),
    )
    .unwrap();
    assert_eq!(evidence["outcome"], "rejected");
    assert_eq!(evidence["decision_hash"], rejected.decision_hash.to_hex());

    // Advance the stream so the same command would now be legal.
    accepted(exec(
        &store,
        &stream,
        create_cmd("first"),
        &context("cmd-create", "planner", "research", 0, policy_ref(1)),
        &p,
    ));
    accepted(exec(
        &store,
        &stream,
        claim_cmd(),
        &context("cmd-claim", "worker", "research", 1, policy_ref(1)),
        &p,
    ));
    accepted(exec(
        &store,
        &stream,
        submit_cmd(),
        &context("cmd-submit", "worker", "research", 2, policy_ref(1)),
        &p,
    ));
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        3
    );

    // Retrying the old rejected command id still returns the old rejection.
    let retry = exec(&store, &stream, validate_cmd(), &rejected_ctx, &p).unwrap();
    assert_eq!(retry.outcome, CommandOutcome::Rejected);
    assert!(retry.receipt.replay_from_cache);
    assert_eq!(retry.decision_hash, rejected.decision_hash);
    assert_eq!(retry.rejection, Some(rejection));
    assert_eq!(retry.events.len(), 0);
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        3,
        "rejected retry must not append"
    );

    // A new command id succeeds in the new state.
    let fresh = accepted(exec(
        &store,
        &stream,
        validate_cmd(),
        &context(
            "cmd-validate-new",
            "validator",
            "research",
            3,
            policy_ref(1),
        ),
        &p,
    ));
    assert_eq!(fresh.receipt.version, StreamVersion(4));
}

#[test]
fn ar_id_04_rejected_command_retry_after_advance_via_execute_on_stream() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("id-04");
    let p = policy();
    let rejected_ctx = context("cmd-reject", "validator", "research", 0, policy_ref(1));
    let err = execute_on_stream(
        &replay_state(&store, &stream),
        &stream,
        validate_cmd(),
        &rejected_ctx,
        &p,
        &store,
        &factory(&stream),
    )
    .unwrap_err();
    match err {
        RuntimeError::Rejected(detail) => assert!(detail.contains("InvalidTransition"), "{detail}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
    let record = store
        .command_record(
            &TenantId::from_verified("research"),
            &CommandId::from_verified("cmd-reject"),
        )
        .unwrap()
        .expect("rejection record");
    assert_eq!(record.outcome, CommandOutcome::Rejected);

    accepted(exec(
        &store,
        &stream,
        create_cmd("first"),
        &context("cmd-c1", "planner", "research", 0, policy_ref(1)),
        &p,
    ));
    accepted(exec(
        &store,
        &stream,
        claim_cmd(),
        &context("cmd-c2", "worker", "research", 1, policy_ref(1)),
        &p,
    ));
    accepted(exec(
        &store,
        &stream,
        submit_cmd(),
        &context("cmd-c3", "worker", "research", 2, policy_ref(1)),
        &p,
    ));
    let len_before = store.stream_len(&TenantId::from_verified("research"), &stream);
    let err = execute_on_stream(
        &replay_state(&store, &stream),
        &stream,
        validate_cmd(),
        &rejected_ctx,
        &p,
        &store,
        &factory(&stream),
    )
    .unwrap_err();
    match err {
        RuntimeError::Rejected(detail) => assert!(detail.contains("InvalidTransition"), "{detail}"),
        other => panic!("expected original Rejected, got {other:?}"),
    }
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        len_before
    );
    let after = store
        .command_record(
            &TenantId::from_verified("research"),
            &CommandId::from_verified("cmd-reject"),
        )
        .unwrap()
        .unwrap();
    assert_eq!(after.decision_hash, record.decision_hash);
}

#[test]
fn ar_id_05_receipt_carries_real_timestamp_and_rejection_evidence() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("id-05");
    let p = policy();
    let mut ctx = context("cmd-ts", "validator", "research", 0, policy_ref(1));
    ctx.supplied_timestamp = "2030-05-06T07:08:09Z".into();
    let result = exec(&store, &stream, validate_cmd(), &ctx, &p).unwrap();
    assert_eq!(result.outcome, CommandOutcome::Rejected);
    let record = store
        .command_record(
            &TenantId::from_verified("research"),
            &CommandId::from_verified("cmd-ts"),
        )
        .unwrap()
        .unwrap();
    assert_eq!(record.recorded_at, "2030-05-06T07:08:09Z");
    let audits = store.audit_records().unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].recorded_at, "2030-05-06T07:08:09Z");
    assert_eq!(audits[0].decision_hash, result.decision_hash);
    assert_ne!(audits[0].command_hash, Hash256::ZERO);
    let evidence: serde_json::Value = serde_json::from_slice(
        &store
            .decision_evidence(
                &TenantId::from_verified("research"),
                &CommandId::from_verified("cmd-ts"),
            )
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(evidence["outcome"], "rejected");
    assert_eq!(evidence["reason"]["code"], "InvalidTransition");
}

#[test]
fn ar_id_06_empty_timestamp_is_rejected_and_writes_nothing() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("id-06");
    let p = policy();
    let mut ctx = context("cmd-empty-ts", "planner", "research", 0, policy_ref(1));
    ctx.supplied_timestamp = "   ".into();
    let err = exec(&store, &stream, create_cmd("x"), &ctx, &p).unwrap_err();
    assert!(matches!(err, RuntimeError::InvalidContext(_)));
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        0
    );
    assert!(store
        .command_record(
            &TenantId::from_verified("research"),
            &CommandId::from_verified("cmd-empty-ts")
        )
        .unwrap()
        .is_none());
}

#[test]
fn ar_id_07_same_command_receipt_is_reusable_across_commands_without_writes() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("id-07");
    let p = policy();
    let c1 = context("cmd-c", "planner", "research", 0, policy_ref(1));
    let first = accepted(exec(&store, &stream, create_cmd("x"), &c1, &p));
    let c2 = context("cmd-k", "worker", "research", 1, policy_ref(1));
    let second = accepted(exec(&store, &stream, claim_cmd(), &c2, &p));

    let retry2 = accepted(exec(&store, &stream, claim_cmd(), &c2, &p));
    assert!(retry2.receipt.replay_from_cache);
    assert_eq!(retry2.receipt.version, second.receipt.version);
    assert_eq!(retry2.decision_hash, second.decision_hash);
    assert_eq!(retry2.events, second.events);
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        2
    );
    assert_eq!(store.outbox().unwrap().len(), 2);
    assert_eq!(
        store
            .command_record(
                &TenantId::from_verified("research"),
                &CommandId::from_verified("cmd-c")
            )
            .unwrap()
            .unwrap()
            .version,
        first.receipt.version
    );
    // ResourceRef import keeps the command wire shape exercised.
    let _ = ResourceRef {
        resource_id: "db".into(),
        resource_stream_version: StreamVersion(0),
        resource_head_hash: Hash256::ZERO,
    };
}
