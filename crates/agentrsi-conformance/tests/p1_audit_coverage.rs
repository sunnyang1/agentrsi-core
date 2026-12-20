//! P1.2 audit coverage and fail-closed semantics (ADR-011 §11):
//! - unknown event schema versions are `unsupported`, never pass or a
//!   mislabelled hash mismatch;
//! - shared-resource acquire/release transitions are committed stream events
//!   (`resource.claimed` / `resource.released`) and covered by full audit.

use agentrsi_audit::{verify_stream, AuditMode, AuditStatus, Keyring, VerifyOptions};
use agentrsi_crypto::{event_hash_v2, EventSigner};
use agentrsi_engine::Aggregate;
use agentrsi_governance::{AnchorSpec, GateEnv, TaskCommand, TaskState};
use agentrsi_runtime::{commit_outcome, prepare_context, EnvelopeFactory};
use agentrsi_store::{EventStore, InMemoryEventStore};
use agentrsi_types::*;

fn policy_ref() -> PolicyRef {
    PolicyRef {
        policy_id: PolicyId::from_verified("adl-task-governance"),
        version: PolicyVersion(1),
        content_hash: Hash256::from_bytes([7; 32]),
        ruleset_hash: Hash256::ZERO,
    }
}

fn resource_policy() -> PolicySnapshot {
    AnchorSpec {
        enforce_identity: false,
        enforce_lineage: false,
        enforce_circuit_breaker: false,
        shared_resources: vec!["res-1".into()],
        ..Default::default()
    }
    .to_policy_snapshot(policy_ref())
}

fn context(id: &str, actor: &str, expected: u64) -> CommandContext {
    CommandContext {
        command_id: CommandId::from_verified(id),
        actor: ActorId::from_verified(actor),
        tenant: TenantId::from_verified("research"),
        correlation_id: CorrelationId::from_verified("corr-p1-res"),
        causation_id: None,
        supplied_timestamp: "2026-01-01T00:00:00Z".into(),
        expected_version: StreamVersion(expected),
        policy_ref: policy_ref(),
        request_hash: Hash256::ZERO,
    }
}

fn replay(store: &InMemoryEventStore, stream: &StreamId) -> TaskState {
    let tenant = TenantId::from_verified("research");
    let events = store
        .read_stream(&tenant, stream, StreamVersion::ZERO, usize::MAX)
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

struct Harness {
    store: InMemoryEventStore,
    stream: StreamId,
    policy: PolicySnapshot,
    signer: EventSigner,
    keyring: Keyring,
}

impl Harness {
    fn new() -> Self {
        let signer = EventSigner::from_seed_hex(
            ActorId::from_verified("did:key:resource-writer"),
            1,
            &"66".repeat(32),
        )
        .unwrap();
        let mut keyring = Keyring::new();
        keyring.insert("did:key:resource-writer", 1, signer.verifying_key());
        Self {
            store: InMemoryEventStore::new(),
            stream: StreamId::task("p1-resource"),
            policy: resource_policy(),
            signer,
            keyring,
        }
    }

    fn commit(&self, command: TaskCommand, ctx: &CommandContext, env: GateEnv) -> Vec<String> {
        let state = replay(&self.store, &self.stream);
        let prepared = prepare_context(&command, &self.stream, ctx, &self.policy).unwrap();
        let outcome = state.decide_with_env(command, &prepared, &self.policy, &env);
        let factory = EnvelopeFactory::new("evt-p1-res").with_signer(self.signer.clone());
        let result = commit_outcome(
            &state,
            &self.stream,
            outcome,
            &prepared,
            &self.policy,
            &self.store,
            &factory,
        )
        .unwrap();
        assert_eq!(
            result.outcome,
            CommandOutcome::Accepted,
            "rejected: {:?}",
            result.rejection
        );
        result
            .events
            .iter()
            .map(|e| e.content.payload.event_type().to_string())
            .collect()
    }

    fn events(&self) -> Vec<EventEnvelope> {
        self.store
            .read_stream(
                &TenantId::from_verified("research"),
                &self.stream,
                StreamVersion::ZERO,
                usize::MAX,
            )
            .unwrap()
    }

    fn audit(&self) -> agentrsi_audit::AuditReport {
        let events = self.events();
        let options = VerifyOptions {
            from: StreamVersion::ZERO,
            to: None,
            keyring: &self.keyring,
            policy: Some(&self.policy),
            tenant: None,
            mode: AuditMode::Full,
        };
        verify_stream(&self.stream, &events, &options).unwrap()
    }
}

#[test]
fn ar_res_01_resource_transitions_are_committed_events_and_audited() {
    let h = Harness::new();
    let created = h.commit(
        TaskCommand::Create {
            objective: "shared resource".into(),
            required_capabilities: vec![],
            parent_task_id: None,
            priority: 0,
            scope: "public".into(),
            tenant: None,
            input_ref: None,
            db_ref: Some("res-1".into()),
        },
        &context("cmd-res-create", "planner", 0),
        GateEnv::default(),
    );
    assert_eq!(created, vec!["task.created"]);

    let claim_env = GateEnv {
        resource_state: Some(ResourceState::new("res-1")),
        ..Default::default()
    };
    let claimed = h.commit(
        TaskCommand::Claim {
            agent_did: "worker".into(),
            resource: Some(ResourceRef {
                resource_id: "res-1".into(),
                resource_stream_version: StreamVersion::ZERO,
                resource_head_hash: Hash256::ZERO,
            }),
        },
        &context("cmd-res-claim", "worker", 1),
        claim_env,
    );
    assert_eq!(claimed, vec!["resource.claimed", "task.claimed"]);
    let held = h
        .store
        .resource_state("res-1")
        .unwrap()
        .expect("resource state recorded");
    assert_eq!(held.holder, Some(ActorId::from_verified("worker")));
    assert_eq!(held.task_id, Some(h.stream.clone()));
    assert_eq!(held.version, StreamVersion(1));

    // Intermediate full audit covers the resource events and passes.
    let report = h.audit();
    assert_eq!(report.status, AuditStatus::Pass);
    assert_eq!(report.event_count, 3);
    assert_eq!(report.signature_summary.verified, 3);
    assert_eq!(report.signature_summary.unsigned, 0);
    assert!(report.projection_summary.consistent);

    let closed = h.commit(
        TaskCommand::Close {
            outcome: "cancelled".into(),
            reason: "release".into(),
        },
        &context("cmd-res-close", "planner", 3),
        GateEnv::default(),
    );
    assert_eq!(closed, vec!["resource.released", "task.closed"]);
    let released = h
        .store
        .resource_state("res-1")
        .unwrap()
        .expect("resource state retained");
    assert_eq!(released.holder, None);
    assert_eq!(released.task_id, None);
    assert_eq!(released.version, StreamVersion(2));

    let events = h.events();
    let kinds: Vec<&str> = events
        .iter()
        .map(|e| e.content.payload.event_type())
        .collect();
    assert_eq!(
        kinds,
        vec![
            "task.created",
            "resource.claimed",
            "task.claimed",
            "resource.released",
            "task.closed"
        ]
    );
    let report = h.audit();
    assert_eq!(report.status, AuditStatus::Pass);
    assert_eq!(report.event_count, 5);
    assert_eq!(report.signature_summary.verified, 5);
    assert!(report.projection_summary.consistent);
    let state = replay(&h.store, &h.stream);
    assert_eq!(state.version, StreamVersion(5));
    assert_eq!(state.status.as_str(), "closed");
}

#[test]
fn ar_res_02_unknown_schema_version_is_unsupported_not_pass() {
    let key = EventSigner::from_seed_hex(
        ActorId::from_verified("did:key:writer"),
        1,
        &"77".repeat(32),
    )
    .unwrap();
    let stream = StreamId::task("p1-schema");
    let payload = EventPayload::TaskCreated(TaskCreatedV1 {
        objective: "unknown schema".into(),
        required_capabilities: vec![],
        parent_task_id: None,
        priority: 0,
        scope: "public".into(),
        tenant: None,
        input_ref: None,
        db_ref: None,
    });
    let content = EventContent {
        schema_version: SchemaVersion(3),
        stream_id: stream.clone(),
        stream_version: StreamVersion(1),
        event_id: EventId::from_verified("evt-schema-3"),
        event_type: payload.event_type().into(),
        actor: ActorId::from_verified("planner"),
        tenant: TenantId::from_verified("research"),
        recorded_at: "2026-01-01T00:00:00Z".into(),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        command_id: CommandId::from_verified("cmd-schema"),
        policy_ref: None,
        previous_event_id: None,
        previous_hash: None,
        payload,
    };
    // The canonical encoder refuses non-V2 content, so a forged event can at
    // most carry a bogus hash; audit must reject by schema before L2 and
    // never report pass / generic hash mismatch.
    assert!(event_hash_v2(&content).is_err());
    let forged = EventEnvelope {
        content,
        hash: Hash256::from_bytes([5; 32]),
        signatures: vec![key.sign_event_hash(Hash256::from_bytes([5; 32]))],
    };
    let mut keyring = Keyring::new();
    keyring.insert("did:key:writer", 1, key.verifying_key());
    let for_mode = |mode: AuditMode| VerifyOptions {
        from: StreamVersion::ZERO,
        to: None,
        keyring: &keyring,
        policy: None,
        tenant: None,
        mode,
    };
    for mode in [AuditMode::Full, AuditMode::HashOnly] {
        let report =
            verify_stream(&stream, std::slice::from_ref(&forged), &for_mode(mode)).unwrap();
        assert_eq!(report.status, AuditStatus::Unsupported, "mode {mode:?}");
        let divergence = report.first_divergence.expect("located divergence");
        assert_eq!(divergence.error_code, "unsupported_schema_version");
        assert_eq!(divergence.event_id, "evt-schema-3");
        assert_eq!(divergence.actual_state, "schema_v3");
        assert!(!report.projection_summary.consistent);
    }
}
