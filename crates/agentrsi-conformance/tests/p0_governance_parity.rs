//! P0-06 state machine parity tests: decide, fold, TaskProjection and the
//! independent semantic auditor agree on closing rules and normal transitions.
//! AR-GOV-01 .. AR-GOV-07 (ADR-011 §5).

use agentrsi_audit::semantic::{IndependentTaskState, SemanticVerdict, Status};
use agentrsi_engine::{finalize_decision, Aggregate};
use agentrsi_governance::{
    close_outcome_allowed, AnchorSpec, GateEnv, TaskCommand, TaskState, TaskStatus,
};
use agentrsi_projections::TaskProjection;
use agentrsi_runtime::{commit_outcome, prepare_context, EnvelopeFactory, RuntimeError};
use agentrsi_store::{EventStore, InMemoryEventStore};
use agentrsi_types::*;

fn policy_ref() -> PolicyRef {
    PolicyRef {
        policy_id: PolicyId::from_verified("adl-task-governance"),
        version: PolicyVersion(1),
        content_hash: Hash256::from_bytes([2; 32]),
        ruleset_hash: Hash256::ZERO,
    }
}

fn policy() -> PolicySnapshot {
    let anchor = AnchorSpec {
        enforce_identity: false,
        enforce_lineage: false,
        enforce_circuit_breaker: false,
        ..Default::default()
    };
    anchor.to_policy_snapshot(policy_ref())
}

fn context(expected_version: u64) -> CommandContext {
    CommandContext {
        command_id: CommandId::from_verified("cmd-parity"),
        actor: ActorId::from_verified("planner"),
        tenant: TenantId::from_verified("research"),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        supplied_timestamp: "2026-01-01T00:00:00Z".into(),
        expected_version: StreamVersion(expected_version),
        policy_ref: policy_ref(),
        request_hash: Hash256::ZERO,
    }
}

fn task_state(status: TaskStatus, version: u64) -> TaskState {
    TaskState {
        stream_id: StreamId::task("t1"),
        status,
        version: StreamVersion(version),
        ..TaskState::default()
    }
}

fn envelope(version: u64, payload: EventPayload) -> EventEnvelope {
    let content = EventContent {
        schema_version: SchemaVersion::V2,
        stream_id: StreamId::task("t1"),
        stream_version: StreamVersion(version),
        event_id: EventId::from_verified(format!("evt-{version}")),
        event_type: payload.event_type().into(),
        actor: ActorId::from_verified("planner"),
        tenant: TenantId::from_verified("research"),
        recorded_at: "2026-01-01T00:00:00Z".into(),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        command_id: CommandId::from_verified("cmd-parity"),
        policy_ref: None,
        previous_event_id: None,
        previous_hash: None,
        payload,
    };
    let hash = agentrsi_crypto::event_hash_v2(&content).unwrap();
    EventEnvelope {
        content,
        hash,
        signatures: vec![],
    }
}

fn semantic_status(status: TaskStatus) -> Status {
    match status {
        TaskStatus::Open => Status::Open,
        TaskStatus::Assigned => Status::Assigned,
        TaskStatus::InProgress => Status::InProgress,
        TaskStatus::Submitted => Status::Submitted,
        TaskStatus::Validated => Status::Validated,
        TaskStatus::Rejected => Status::Rejected,
        TaskStatus::Closed => Status::Closed,
    }
}

fn semantic_state(status: TaskStatus, version: u64) -> IndependentTaskState {
    IndependentTaskState {
        status: semantic_status(status),
        version: StreamVersion(version),
        rework: 0,
        holder: None,
    }
}

fn projection_state(status: TaskStatus) -> TaskProjection {
    TaskProjection {
        stream_id: "task:t1".into(),
        status: match status {
            TaskStatus::Open => "open",
            TaskStatus::Assigned => "assigned",
            TaskStatus::InProgress => "in_progress",
            TaskStatus::Submitted => "submitted",
            TaskStatus::Validated => "validated",
            TaskStatus::Rejected => "rejected",
            TaskStatus::Closed => "closed",
        }
        .into(),
        version: StreamVersion(0),
        ..TaskProjection::default()
    }
}

fn decide_allows(status: TaskStatus, version: u64, command: TaskCommand) -> bool {
    let state = task_state(status, version);
    let outcome = state.decide_with_env(command, &context(version), &policy(), &GateEnv::default());
    matches!(outcome, DecisionOutcome::Accepted(_))
}

fn fold_allows(status: TaskStatus, version: u64, payload: &EventPayload) -> bool {
    task_state(status, version).fold(payload).is_ok()
}

fn projection_allows(status: TaskStatus, payload: &EventPayload) -> bool {
    projection_state(status).apply_payload(payload).is_ok()
}

fn semantic_allows(status: TaskStatus, version: u64, payload: &EventPayload) -> bool {
    let event = envelope(version + 1, payload.clone());
    semantic_state(status, version).fold_independent(&event).1 == SemanticVerdict::Consistent
}

#[test]
fn ar_gov_01_to_04_close_outcome_table_is_identical_everywhere() {
    let statuses = [
        TaskStatus::Open,
        TaskStatus::Assigned,
        TaskStatus::InProgress,
        TaskStatus::Submitted,
        TaskStatus::Validated,
        TaskStatus::Rejected,
        TaskStatus::Closed,
    ];
    let outcomes = ["accepted", "completed", "rejected", "cancelled", "bogus"];
    for status in statuses {
        for outcome in outcomes {
            let version = if status == TaskStatus::Open { 0 } else { 1 };
            let expected = close_outcome_allowed(status, outcome);
            let payload = EventPayload::TaskClosed(TaskClosedV1 {
                outcome: outcome.into(),
                reason: "test".into(),
            });
            let decision = decide_allows(
                status,
                version,
                TaskCommand::Close {
                    outcome: outcome.into(),
                    reason: "test".into(),
                },
            );
            let fold = fold_allows(status, version, &payload);
            let projection = projection_allows(status, &payload);
            let semantic = semantic_allows(status, version, &payload);
            assert_eq!(
                decision, expected,
                "decide mismatch status={status:?} outcome={outcome}"
            );
            assert_eq!(
                fold, expected,
                "fold mismatch status={status:?} outcome={outcome}"
            );
            assert_eq!(
                projection, expected,
                "projection mismatch status={status:?} outcome={outcome}"
            );
            assert_eq!(
                semantic, expected,
                "independent audit mismatch status={status:?} outcome={outcome}"
            );
        }
    }
}

#[test]
fn ar_gov_05_created_is_genesis_only_in_all_four_implementations() {
    let create_payload = EventPayload::TaskCreated(TaskCreatedV1 {
        objective: "x".into(),
        required_capabilities: vec![],
        parent_task_id: None,
        priority: 0,
        scope: "public".into(),
        tenant: None,
        input_ref: None,
        db_ref: None,
    });
    let create_cmd = TaskCommand::Create {
        objective: "x".into(),
        required_capabilities: vec![],
        parent_task_id: None,
        priority: 0,
        scope: "public".into(),
        tenant: None,
        input_ref: None,
        db_ref: None,
    };

    // Empty stream (version 0, open): accepted everywhere.
    assert!(decide_allows(TaskStatus::Open, 0, create_cmd.clone()));
    assert!(fold_allows(TaskStatus::Open, 0, &create_payload));
    // A truly empty projection has version 0 and no status yet.
    assert!(TaskProjection::default()
        .apply_payload(&create_payload)
        .is_ok());
    assert!(semantic_allows(TaskStatus::Open, 0, &create_payload));

    // Repeated Create on a non-empty stream: rejected everywhere.
    assert!(!decide_allows(TaskStatus::Open, 1, create_cmd.clone()));
    assert!(!fold_allows(TaskStatus::Open, 1, &create_payload));
    // Projection with version 1 / status open rejects via genesis check.
    let mut projection = projection_state(TaskStatus::Open);
    projection.version = StreamVersion(1);
    assert!(projection.apply_payload(&create_payload).is_err());
    assert!(!semantic_allows(TaskStatus::Open, 1, &create_payload));

    // Empty version but non-open status is also rejected.
    assert!(!decide_allows(TaskStatus::Closed, 0, create_cmd));
    assert!(!fold_allows(TaskStatus::Closed, 0, &create_payload));
    assert!(!projection_allows(TaskStatus::Closed, &create_payload));
    assert!(!semantic_allows(TaskStatus::Closed, 0, &create_payload));
}

#[test]
fn ar_gov_06_normal_transition_table_matches_across_all_implementations() {
    let statuses = [
        TaskStatus::Open,
        TaskStatus::Assigned,
        TaskStatus::InProgress,
        TaskStatus::Submitted,
        TaskStatus::Validated,
        TaskStatus::Rejected,
        TaskStatus::Closed,
    ];
    for status in statuses {
        let version = if status == TaskStatus::Open { 0 } else { 1 };

        let assigned = EventPayload::TaskAssigned(TaskAssignedV1 {
            agent_did: "worker".into(),
        });
        let assign_cmd = TaskCommand::Assign {
            agent_did: "worker".into(),
        };
        let expected = status.can_transition_to(TaskStatus::Assigned);
        assert_eq!(
            decide_allows(status, version, assign_cmd),
            expected,
            "decide assign from {status:?}"
        );
        assert_eq!(
            fold_allows(status, version, &assigned),
            expected,
            "fold assign from {status:?}"
        );
        assert_eq!(
            projection_allows(status, &assigned),
            expected,
            "projection assign from {status:?}"
        );
        assert_eq!(
            semantic_allows(status, version, &assigned),
            expected,
            "semantic assign from {status:?}"
        );

        let claimed = EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did: "worker".into(),
            resource: None,
        });
        let claim_cmd = TaskCommand::Claim {
            agent_did: "worker".into(),
            resource: None,
        };
        let expected = status.can_transition_to(TaskStatus::InProgress);
        assert_eq!(
            decide_allows(status, version, claim_cmd),
            expected,
            "decide claim from {status:?}"
        );
        assert_eq!(
            fold_allows(status, version, &claimed),
            expected,
            "fold claim from {status:?}"
        );
        assert_eq!(
            projection_allows(status, &claimed),
            expected,
            "projection claim from {status:?}"
        );
        assert_eq!(
            semantic_allows(status, version, &claimed),
            expected,
            "semantic claim from {status:?}"
        );

        let submitted = EventPayload::TaskSubmitted(TaskSubmittedV1 {
            result_ref: "r1".into(),
            summary: "s".into(),
            confidence: Confidence::ZERO,
        });
        let submit_cmd = TaskCommand::Submit {
            result_ref: "r1".into(),
            summary: "s".into(),
            confidence: Confidence::ZERO,
        };
        let expected = status.can_transition_to(TaskStatus::Submitted);
        assert_eq!(
            decide_allows(status, version, submit_cmd),
            expected,
            "decide submit from {status:?}"
        );
        assert_eq!(
            fold_allows(status, version, &submitted),
            expected,
            "fold submit from {status:?}"
        );
        assert_eq!(
            projection_allows(status, &submitted),
            expected,
            "projection submit from {status:?}"
        );
        assert_eq!(
            semantic_allows(status, version, &submitted),
            expected,
            "semantic submit from {status:?}"
        );

        let validated = EventPayload::TaskValidated(TaskValidatedV1 {
            accepted: true,
            confidence: Confidence::ZERO,
            critique: String::new(),
        });
        let validate_cmd = TaskCommand::Validate {
            accepted: true,
            confidence: Confidence::ZERO,
            critique: String::new(),
        };
        let expected = status.can_transition_to(TaskStatus::Validated);
        assert_eq!(
            decide_allows(status, version, validate_cmd),
            expected,
            "decide validate+ from {status:?}"
        );
        assert_eq!(
            fold_allows(status, version, &validated),
            expected,
            "fold validate+ from {status:?}"
        );
        assert_eq!(
            projection_allows(status, &validated),
            expected,
            "projection validate+ from {status:?}"
        );
        assert_eq!(
            semantic_allows(status, version, &validated),
            expected,
            "semantic validate+ from {status:?}"
        );

        let rejected = EventPayload::TaskValidated(TaskValidatedV1 {
            accepted: false,
            confidence: Confidence::ZERO,
            critique: String::new(),
        });
        let reject_cmd = TaskCommand::Validate {
            accepted: false,
            confidence: Confidence::ZERO,
            critique: String::new(),
        };
        let expected = status.can_transition_to(TaskStatus::Rejected);
        assert_eq!(
            decide_allows(status, version, reject_cmd),
            expected,
            "decide validate- from {status:?}"
        );
        assert_eq!(
            fold_allows(status, version, &rejected),
            expected,
            "fold validate- from {status:?}"
        );
        assert_eq!(
            projection_allows(status, &rejected),
            expected,
            "projection validate- from {status:?}"
        );
        assert_eq!(
            semantic_allows(status, version, &rejected),
            expected,
            "semantic validate- from {status:?}"
        );
    }
}

#[test]
fn ar_gov_07_fold_failure_aborts_commit_before_store_transaction() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("gov-07");
    let p = policy();
    let base = context(0);
    let command = TaskCommand::Close {
        outcome: "accepted".into(),
        reason: "illegal at open".into(),
    };
    let prepared = prepare_context(&command, &stream, &base, &p).unwrap();

    // A decision that looks valid by hash but emits an event that cannot be
    // folded (Close accepted from Open). commit_outcome must reject before
    // touching storage.
    let payload = EventPayload::TaskClosed(TaskClosedV1 {
        outcome: "accepted".into(),
        reason: "illegal at open".into(),
    });
    let decision = finalize_decision(Decision {
        expected_version: StreamVersion::ZERO,
        events: vec![payload],
        audit_records: vec![],
        outbox_intents: vec![],
        decision_hash: Hash256::ZERO,
    })
    .unwrap();
    let factory = EnvelopeFactory::new("evt-gov-07");
    let error = commit_outcome(
        &TaskState::default(),
        &stream,
        DecisionOutcome::Accepted(decision),
        &prepared,
        &p,
        &store,
        &factory,
    )
    .unwrap_err();
    assert!(matches!(error, RuntimeError::FoldFailed(_)), "{error:?}");
    assert!(store
        .head(&TenantId::from_verified("research"), &stream)
        .unwrap()
        .is_none());
    assert_eq!(
        store.stream_len(&TenantId::from_verified("research"), &stream),
        0
    );
    assert!(store.audit_records().unwrap().is_empty());
    assert!(store.outbox().unwrap().is_empty());
    assert!(store
        .command_record(
            &TenantId::from_verified("research"),
            &CommandId::from_verified("cmd-parity")
        )
        .unwrap()
        .is_none());
}

#[test]
fn ar_gov_08_full_lifecycle_projection_and_independent_audit_agree() {
    let events = [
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
            agent_did: "worker".into(),
            resource: None,
        }),
        EventPayload::TaskSubmitted(TaskSubmittedV1 {
            result_ref: "r1".into(),
            summary: "s".into(),
            confidence: Confidence::ZERO,
        }),
        EventPayload::TaskValidated(TaskValidatedV1 {
            accepted: true,
            confidence: Confidence::ZERO,
            critique: String::new(),
        }),
        EventPayload::TaskClosed(TaskClosedV1 {
            outcome: "accepted".into(),
            reason: "done".into(),
        }),
    ];
    let mut state = TaskState::default();
    let mut projection = TaskProjection::default();
    let mut envelopes = Vec::new();
    for (index, payload) in events.iter().enumerate() {
        let version = StreamVersion(index as u64 + 1);
        state = state.fold(payload).expect("fold lifecycle");
        assert_eq!(
            state.status,
            match index {
                0 => TaskStatus::Open,
                1 => TaskStatus::InProgress,
                2 => TaskStatus::Submitted,
                3 => TaskStatus::Validated,
                _ => TaskStatus::Closed,
            }
        );
        projection
            .apply_payload(payload)
            .expect("projection lifecycle");
        envelopes.push(envelope(version.0, payload.clone()));
    }
    assert_eq!(projection.status, "closed");
    let (semantic, verdict) = IndependentTaskState::verify_all(&envelopes);
    assert_eq!(verdict, None);
    assert_eq!(semantic.status, Status::Closed);
    assert_eq!(semantic.version, StreamVersion(5));
    assert_eq!(projection.rework_loops, 0);
    assert_eq!(state.rework_loops, 0);
}
