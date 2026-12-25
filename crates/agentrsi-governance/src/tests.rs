use super::*;

fn claims(n: usize) -> Vec<EventPayload> {
    let mut events = vec![EventPayload::TaskCreated(TaskCreatedV1 {
        objective: "x".into(),
        required_capabilities: vec![],
        parent_task_id: None,
        priority: 0,
        scope: "public".into(),
        tenant: None,
        input_ref: None,
        db_ref: None,
    })];
    for i in 0..n {
        events.push(EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did: format!("did:key:a{i}"),
            resource: None,
        }));
        events.push(EventPayload::TaskValidated(TaskValidatedV1 {
            accepted: false,
            confidence: Confidence::ZERO,
            critique: String::new(),
        }));
    }
    events
}

#[test]
fn transition_table_matches_python() {
    assert!(TaskStatus::Open.can_transition_to(TaskStatus::Assigned));
    assert!(TaskStatus::Open.can_transition_to(TaskStatus::InProgress));
    assert!(TaskStatus::Open.can_transition_to(TaskStatus::Closed));
    assert!(!TaskStatus::Open.can_transition_to(TaskStatus::Submitted));
    assert!(TaskStatus::Assigned.can_transition_to(TaskStatus::InProgress));
    assert!(!TaskStatus::Assigned.can_transition_to(TaskStatus::Closed));
    assert!(!TaskStatus::Closed.can_transition_to(TaskStatus::Open));
}

#[test]
fn rework_loop_count_matches_python() {
    assert_eq!(count_rework_loops(claims(1).iter()), 0); // reject only, no re-claim
    let mut events = claims(1);
    events.push(EventPayload::TaskClaimed(TaskClaimedV1 {
        agent_did: "did:key:a0".into(),
        resource: None,
    }));
    assert_eq!(count_rework_loops(events.iter()), 1);
}

#[test]
fn rejection_releases_holder() {
    let events = claims(1);
    assert_eq!(current_claim_holder(events.iter()), None);
}

#[test]
fn resource_acquire_is_idempotent_and_conflicts() {
    let state = ResourceState::new("prod-db");
    let holder = ActorId::new("did:key:zA").unwrap();
    let task = StreamId::task("t1");
    let acquired = state.acquire(holder.clone(), task.clone()).unwrap();
    assert_eq!(acquired.acquire(holder, task.clone()).unwrap(), acquired);
    let other = ActorId::new("did:key:zB").unwrap();
    assert!(acquired.acquire(other, StreamId::task("t2")).is_err());
}

#[test]
fn circuit_breaker_threshold_matches_python() {
    use agentrsi_types::{CommandId, CorrelationId, PolicyId, PolicyVersion, TenantId};

    let anchor = AnchorSpec {
        rework_threshold: 3,
        ..AnchorSpec::default()
    };
    let base_ctx = |actor: &str| CommandContext {
        command_id: CommandId::from_verified("cmd"),
        actor: ActorId::from_verified(actor),
        tenant: TenantId::from_verified("research"),
        correlation_id: CorrelationId::from_verified("task:t1"),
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
    };
    let policy = anchor.to_policy_snapshot(base_ctx("planner").policy_ref.clone());
    let mut state = TaskState {
        stream_id: StreamId::task("t1"),
        ..TaskState::default()
    };
    let env = |state: &mut TaskState, actor: &str| GateEnv {
        known_capabilities: Some(vec![]),
        known_parents: Some(vec![]),
        active_actors: Some(vec![ActorId::from_verified(actor)]),
        resource_state: Some(ResourceState::new(format!("res:{}", state.stream_id))),
    };
    let accept = |state: &mut TaskState, command: TaskCommand, actor: &str| {
        let mut ctx = base_ctx(actor);
        ctx.expected_version = state.version;
        let env = env(state, actor);
        match state.decide_with_env(command, &ctx, &policy, &env) {
            DecisionOutcome::Accepted(d) => {
                for payload in &d.events {
                    *state = state.fold(payload).expect("fold");
                }
                true
            }
            DecisionOutcome::Rejected { .. } => false,
        }
    };

    assert!(accept(
        &mut state,
        TaskCommand::Create {
            objective: "x".into(),
            required_capabilities: vec![],
            parent_task_id: None,
            priority: 0,
            scope: "public".into(),
            tenant: None,
            input_ref: None,
            db_ref: None,
        },
        "planner",
    ));
    let claim = || TaskCommand::Claim {
        agent_did: "did:key:worker".into(),
        resource: None,
    };
    let submit = || TaskCommand::Submit {
        result_ref: "r".into(),
        summary: String::new(),
        confidence: Confidence::ZERO,
    };
    let reject = || TaskCommand::Validate {
        accepted: false,
        confidence: Confidence::ZERO,
        critique: String::new(),
    };

    // Reject 1: prior loops 0 -> loop 1 < 3, allowed.
    assert!(accept(&mut state, claim(), "did:key:worker"));
    assert_eq!(state.rework_loops, 0);
    assert!(accept(&mut state, submit(), "did:key:worker"));
    assert!(accept(&mut state, reject(), "did:key:validator"));
    // Reject 2: prior loops 1 -> loop 2 < 3, allowed.
    assert!(accept(&mut state, claim(), "did:key:worker"));
    assert_eq!(state.rework_loops, 1);
    assert!(accept(&mut state, submit(), "did:key:worker"));
    assert!(accept(&mut state, reject(), "did:key:validator"));
    // Reject 3: prior loops 2 -> loop 3 >= 3, refused.
    assert!(accept(&mut state, claim(), "did:key:worker"));
    assert_eq!(state.rework_loops, 2);
    assert!(accept(&mut state, submit(), "did:key:worker"));
    let mut ctx = base_ctx("did:key:validator");
    ctx.expected_version = state.version;
    let env = env(&mut state, "did:key:validator");
    let outcome = state.decide_with_env(reject(), &ctx, &policy, &env);
    match outcome {
        DecisionOutcome::Rejected { reason, .. } => {
            assert_eq!(reason.code, RejectionCode::ReworkThreshold);
        }
        DecisionOutcome::Accepted(_) => panic!("third rejection must hit the circuit breaker"),
    }
}

#[test]
fn anchor_hash_is_deterministic() {
    assert_eq!(
        AnchorSpec::default().anchor_hash(),
        AnchorSpec::default().anchor_hash()
    );
}
