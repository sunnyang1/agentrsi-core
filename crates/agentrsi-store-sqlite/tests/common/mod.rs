#![allow(dead_code)]
use agentrsi_types::*;

pub fn policy_ref() -> PolicyRef {
    PolicyRef {
        policy_id: PolicyId::from_verified("adl-task-governance"),
        version: PolicyVersion(1),
        content_hash: Hash256::from_bytes([4; 32]),
        ruleset_hash: Hash256::ZERO,
    }
}

pub fn created_payload(objective: &str) -> EventPayload {
    EventPayload::TaskCreated(TaskCreatedV1 {
        objective: objective.into(),
        required_capabilities: vec![],
        parent_task_id: None,
        priority: 0,
        scope: "public".into(),
        tenant: None,
        input_ref: None,
        db_ref: None,
    })
}

pub fn claimed_payload(agent: &str) -> EventPayload {
    EventPayload::TaskClaimed(TaskClaimedV1 {
        agent_did: agent.into(),
        resource: None,
    })
}

pub fn submitted_payload() -> EventPayload {
    EventPayload::TaskSubmitted(TaskSubmittedV1 {
        result_ref: "r1".into(),
        summary: "s".into(),
        confidence: Confidence::ZERO,
    })
}

pub fn validated_payload(accepted: bool) -> EventPayload {
    EventPayload::TaskValidated(TaskValidatedV1 {
        accepted,
        confidence: Confidence::ZERO,
        critique: String::new(),
    })
}

pub fn closed_payload(outcome: &str) -> EventPayload {
    EventPayload::TaskClosed(TaskClosedV1 {
        outcome: outcome.into(),
        reason: "done".into(),
    })
}

/// Build a valid envelope linked to `prev` (if any).
pub fn event(
    stream: &StreamId,
    version: u64,
    command_id: &str,
    payload: EventPayload,
    prev: Option<(EventId, Hash256)>,
) -> EventEnvelope {
    event_with_id(
        stream,
        version,
        command_id,
        payload,
        prev,
        &format!(
            "evt-{}-{version}-{command_id}",
            stream.as_str().replace(':', "_")
        ),
    )
}

pub fn event_with_id(
    stream: &StreamId,
    version: u64,
    command_id: &str,
    payload: EventPayload,
    prev: Option<(EventId, Hash256)>,
    event_id: &str,
) -> EventEnvelope {
    let (previous_event_id, previous_hash) = match prev {
        Some((id, hash)) => (Some(id), Some(hash)),
        None => (None, None),
    };
    let content = EventContent {
        schema_version: SchemaVersion::V2,
        stream_id: stream.clone(),
        stream_version: StreamVersion(version),
        event_id: EventId::from_verified(event_id),
        event_type: payload.event_type().into(),
        actor: ActorId::from_verified("planner"),
        tenant: TenantId::from_verified("research"),
        recorded_at: "2026-01-01T00:00:00Z".into(),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        command_id: CommandId::from_verified(command_id),
        policy_ref: Some(policy_ref()),
        previous_event_id,
        previous_hash,
        payload,
    };
    let hash = agentrsi_crypto::event_hash_v2(&content).unwrap();
    EventEnvelope {
        content,
        hash,
        signatures: vec![],
    }
}

pub fn audit_record(
    audit_id: &str,
    stream: &StreamId,
    decision_hash: Hash256,
    recorded_at: &str,
) -> AuditRecord {
    AuditRecord {
        audit_id: EventId::from_verified(audit_id),
        engine_id: "governance".into(),
        kind: AuditRecordKind::RejectedAttempt,
        command_hash: Hash256::from_bytes([5; 32]),
        decision_hash,
        stream_id: stream.clone(),
        expected_version: StreamVersion::ZERO,
        policy_ref: Some(policy_ref()),
        recorded_at: recorded_at.into(),
        detail: serde_json::json!({"detail": "x"}),
    }
}

pub fn outbox_message(
    message_id: &str,
    stream: &StreamId,
    stream_version: u64,
    payload: serde_json::Value,
) -> OutboxMessage {
    OutboxMessage {
        tenant: TenantId::from_verified("research"),
        message_id: EventId::from_verified(message_id),
        stream_id: stream.clone(),
        stream_version: StreamVersion(stream_version),
        destination: "governance.decisions".into(),
        payload,
    }
}

pub fn resource_state(
    resource_id: &str,
    version: u64,
    holder: Option<&str>,
    task: Option<&str>,
) -> ResourceState {
    ResourceState {
        resource_id: resource_id.into(),
        holder: holder.map(ActorId::from_verified),
        task_id: task.map(StreamId::from_verified),
        version: StreamVersion(version),
        head_hash: Hash256::from_bytes([3; 32]),
        contention_count: 0,
    }
}

pub fn accepted_request(
    stream: &StreamId,
    tenant: &str,
    actor: &str,
    command_id: &str,
    expected: u64,
    events: Vec<EventEnvelope>,
) -> AppendRequest {
    AppendRequest {
        stream_id: stream.clone(),
        expected_version: StreamVersion(expected),
        command_id: CommandId::from_verified(command_id),
        request_hash: Hash256::from_bytes([9; 32]),
        events,
        audit_records: vec![],
        outbox: vec![],
        tenant: TenantId::from_verified(tenant),
        actor: ActorId::from_verified(actor),
        policy_ref: Some(policy_ref()),
        outcome: CommandOutcome::Accepted,
        decision_hash: Hash256::from_bytes([1; 32]),
        rejection: None,
        recorded_at: "2026-01-01T00:00:00Z".into(),
        decision_evidence: Some(serde_json::json!({"outcome": "accepted"})),
        resource_updates: vec![],
    }
}

pub fn rejected_request(
    stream: &StreamId,
    tenant: &str,
    actor: &str,
    command_id: &str,
    expected: u64,
) -> AppendRequest {
    let mut req = accepted_request(stream, tenant, actor, command_id, expected, vec![]);
    req.outcome = CommandOutcome::Rejected;
    req.decision_hash = Hash256::from_bytes([2; 32]);
    req.rejection = Some(Rejection::new(RejectionCode::InvalidTransition, "rejected"));
    req.decision_evidence = Some(serde_json::json!({"outcome": "rejected"}));
    req
}
