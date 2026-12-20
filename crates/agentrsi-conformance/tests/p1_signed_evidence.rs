//! P1.1 signed evidence closure (ADR-011 §11):
//! - runtime commits sign every envelope when a writer signer is attached;
//! - full audit passes only with the matching versioned public key;
//! - key rotation verifies history by the event's referenced key version;
//! - snapshot provenance binds (stream_id, stream_version, head_hash) in a
//!   dedicated signing domain.

use agentrsi_audit::{verify_stream, AuditMode, AuditStatus, Keyring, VerifyOptions};
use agentrsi_crypto::EventSigner;
use agentrsi_engine::Aggregate;
use agentrsi_evolution::{sign_snapshot, verify_snapshot_signature};
use agentrsi_governance::{AnchorSpec, TaskCommand, TaskState};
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

fn policy() -> PolicySnapshot {
    AnchorSpec {
        enforce_identity: false,
        enforce_lineage: false,
        enforce_circuit_breaker: false,
        shared_resources: vec![],
        ..Default::default()
    }
    .to_policy_snapshot(policy_ref())
}

fn context(id: &str, actor: &str, expected: u64) -> CommandContext {
    CommandContext {
        command_id: CommandId::from_verified(id),
        actor: ActorId::from_verified(actor),
        tenant: TenantId::from_verified("research"),
        correlation_id: CorrelationId::from_verified("corr-p1"),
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

fn commit(
    store: &InMemoryEventStore,
    stream: &StreamId,
    command: TaskCommand,
    ctx: &CommandContext,
    signer: Option<&EventSigner>,
) {
    let p = policy();
    let state = replay(store, stream);
    let prepared = prepare_context(&command, stream, ctx, &p).unwrap();
    let outcome = state.decide(command, &prepared, &p);
    let mut factory = EnvelopeFactory::new("evt-p1");
    if let Some(signer) = signer {
        factory = factory.with_signer(signer.clone());
    }
    let result = commit_outcome(&state, stream, outcome, &prepared, &p, store, &factory).unwrap();
    assert_eq!(
        result.outcome,
        CommandOutcome::Accepted,
        "command rejected: {:?}",
        result.rejection
    );
}

fn lifecycle_with_rotation(store: &InMemoryEventStore, stream: &StreamId) {
    let key1 = EventSigner::from_seed_hex(
        ActorId::from_verified("did:key:writer"),
        1,
        &"11".repeat(32),
    )
    .unwrap();
    let key2 = EventSigner::from_seed_hex(
        ActorId::from_verified("did:key:writer"),
        2,
        &"22".repeat(32),
    )
    .unwrap();
    let steps: [(TaskCommand, &str); 5] = [
        (
            TaskCommand::Create {
                objective: "signed lifecycle".into(),
                required_capabilities: vec![],
                parent_task_id: None,
                priority: 0,
                scope: "public".into(),
                tenant: None,
                input_ref: None,
                db_ref: None,
            },
            "planner",
        ),
        (
            TaskCommand::Claim {
                agent_did: "worker".into(),
                resource: None,
            },
            "worker",
        ),
        (
            TaskCommand::Submit {
                result_ref: "artifact:1".into(),
                summary: "ok".into(),
                confidence: Confidence::ZERO,
            },
            "worker",
        ),
        (
            TaskCommand::Validate {
                accepted: true,
                confidence: Confidence::ZERO,
                critique: String::new(),
            },
            "validator",
        ),
        (
            TaskCommand::Close {
                outcome: "accepted".into(),
                reason: String::new(),
            },
            "planner",
        ),
    ];
    for (index, (command, actor)) in steps.into_iter().enumerate() {
        let ctx = context(&format!("cmd-sig-{index}"), actor, index as u64);
        let signer = if index < 2 { &key1 } else { &key2 };
        commit(store, stream, command, &ctx, Some(signer));
    }
}

fn make_ring(entries: &[(&str, u32, &EventSigner)]) -> Keyring {
    let mut ring = Keyring::new();
    for (signer, version, key) in entries {
        ring.insert(*signer, *version, key.verifying_key());
    }
    ring
}

fn options<'a>(ring: &'a Keyring, policy: &'a PolicySnapshot) -> VerifyOptions<'a> {
    VerifyOptions {
        from: StreamVersion::ZERO,
        to: None,
        keyring: ring,
        policy: Some(policy),
        tenant: None,
        mode: AuditMode::Full,
    }
}

#[test]
fn ar_sig_01_runtime_commits_are_signed_and_full_audit_passes() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("p1-signed");
    lifecycle_with_rotation(&store, &stream);
    let events = store
        .read_stream(
            &TenantId::from_verified("research"),
            &stream,
            StreamVersion::ZERO,
            usize::MAX,
        )
        .unwrap();
    assert_eq!(events.len(), 5);
    for event in &events {
        assert_eq!(event.signatures.len(), 1, "committed event must be signed");
        assert_eq!(event.signatures[0].signer.as_str(), "did:key:writer");
    }

    let key1 = EventSigner::from_seed_hex(
        ActorId::from_verified("did:key:writer"),
        1,
        &"11".repeat(32),
    )
    .unwrap();
    let key2 = EventSigner::from_seed_hex(
        ActorId::from_verified("did:key:writer"),
        2,
        &"22".repeat(32),
    )
    .unwrap();
    let stranger = EventSigner::from_seed_hex(
        ActorId::from_verified("did:key:writer"),
        1,
        &"33".repeat(32),
    )
    .unwrap();
    let p = policy();
    let ring = make_ring(&[("did:key:writer", 1, &key1), ("did:key:writer", 2, &key2)]);
    let report = verify_stream(&stream, &events, &options(&ring, &p)).unwrap();
    assert_eq!(report.status, AuditStatus::Pass);
    assert_eq!(report.mode, AuditMode::Full);
    assert_eq!(report.signature_summary.verified, 5);
    assert_eq!(report.signature_summary.unsigned, 0);

    // Wrong registered key material fails closed with a located divergence.
    let wrong_ring = make_ring(&[
        ("did:key:writer", 1, &stranger),
        ("did:key:writer", 2, &key2),
    ]);
    let report = verify_stream(&stream, &events, &options(&wrong_ring, &p)).unwrap();
    assert_eq!(report.status, AuditStatus::Fail);
    assert_eq!(
        report.first_divergence.as_ref().unwrap().error_code,
        "signature_invalid"
    );

    // A store committed without a signer is never a full-mode pass.
    let unsigned_store = InMemoryEventStore::new();
    let unsigned_stream = StreamId::task("p1-unsigned");
    let ctx = context("cmd-unsigned-0", "planner", 0);
    commit(
        &unsigned_store,
        &unsigned_stream,
        TaskCommand::Create {
            objective: "unsigned".into(),
            required_capabilities: vec![],
            parent_task_id: None,
            priority: 0,
            scope: "public".into(),
            tenant: None,
            input_ref: None,
            db_ref: None,
        },
        &ctx,
        None,
    );
    let unsigned = unsigned_store
        .read_stream(
            &TenantId::from_verified("research"),
            &unsigned_stream,
            StreamVersion::ZERO,
            10,
        )
        .unwrap();
    assert!(unsigned[0].signatures.is_empty());
    let report = verify_stream(&unsigned_stream, &unsigned, &options(&ring, &p)).unwrap();
    assert_eq!(report.status, AuditStatus::MissingEvidence);
    assert_eq!(report.signature_summary.unsigned, 1);
}

#[test]
fn ar_sig_02_key_rotation_verifies_history_by_referenced_key_version() {
    let key1 = EventSigner::from_seed_hex(
        ActorId::from_verified("did:key:writer"),
        1,
        &"11".repeat(32),
    )
    .unwrap();
    let key2 = EventSigner::from_seed_hex(
        ActorId::from_verified("did:key:writer"),
        2,
        &"22".repeat(32),
    )
    .unwrap();
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("p1-rotation");
    lifecycle_with_rotation(&store, &stream);
    let events = store
        .read_stream(
            &TenantId::from_verified("research"),
            &stream,
            StreamVersion::ZERO,
            usize::MAX,
        )
        .unwrap();
    let versions: Vec<u32> = events.iter().map(|e| e.signatures[0].key_version).collect();
    assert_eq!(versions, vec![1, 1, 2, 2, 2]);
    let p = policy();

    let both = make_ring(&[("did:key:writer", 1, &key1), ("did:key:writer", 2, &key2)]);
    let report = verify_stream(&stream, &events, &options(&both, &p)).unwrap();
    assert_eq!(report.status, AuditStatus::Pass);
    assert_eq!(report.mode, AuditMode::Full);
    assert_eq!(report.signature_summary.verified, 5);
    assert_eq!(report.signature_summary.missing_key, 0);
    assert_eq!(report.signature_summary.failed, 0);

    // Dropping the retired key must be missing evidence, never a pass or a
    // fallback to the current key.
    let only_current = make_ring(&[("did:key:writer", 2, &key2)]);
    let report = verify_stream(&stream, &events, &options(&only_current, &p)).unwrap();
    assert_eq!(report.status, AuditStatus::MissingEvidence);
    assert_eq!(report.signature_summary.verified, 3);
    assert_eq!(report.signature_summary.missing_key, 2);
    assert!(report.evidence_gap.unwrap().contains("missing_public_key"));

    let only_retired = make_ring(&[("did:key:writer", 1, &key1)]);
    let report = verify_stream(&stream, &events, &options(&only_retired, &p)).unwrap();
    assert_eq!(report.status, AuditStatus::MissingEvidence);
    assert_eq!(report.signature_summary.missing_key, 3);

    // Wrong key material under a version is a located failure.
    let wrong = make_ring(&[("did:key:writer", 1, &key1), ("did:key:writer", 2, &key1)]);
    let report = verify_stream(&stream, &events, &options(&wrong, &p)).unwrap();
    assert_eq!(report.status, AuditStatus::Fail);
    assert_eq!(report.signature_summary.failed, 1);
}

#[test]
fn ar_sig_03_signer_input_is_validated() {
    let actor = ActorId::from_verified("did:key:writer");
    assert!(EventSigner::from_seed_hex(actor.clone(), 0, &"11".repeat(32)).is_err());
    assert!(EventSigner::from_seed_hex(actor.clone(), 1, &"11".repeat(31)).is_err());
    assert!(
        EventSigner::from_seed_hex(ActorId::from_verified("   "), 1, &"11".repeat(32)).is_err()
    );
}

#[test]
fn ar_sig_04_snapshot_provenance_binds_stream_version_and_head() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
    let signer = ActorId::from_verified("did:key:snapshot-signer");
    let stream = "task:snapshot";
    let version = 5u64;
    let head = Hash256::from_bytes([9; 32]);
    let signature = sign_snapshot(stream, version, head, &key, signer.clone(), 1);
    assert_eq!(signature.signer, signer);
    assert_eq!(signature.key_version, 1);

    let verifying = key.verifying_key();
    assert!(verify_snapshot_signature(&verifying, stream, version, head, &signature).is_ok());
    for (other_stream, other_version, other_head) in [
        ("task:other", version, head),
        (stream, version + 1, head),
        (stream, version, Hash256::from_bytes([8; 32])),
    ] {
        assert!(verify_snapshot_signature(
            &verifying,
            other_stream,
            other_version,
            other_head,
            &signature
        )
        .is_err());
    }

    // A checkpoint signature over the same digest does not authenticate a
    // snapshot: domains are separated.
    let checkpoint_sig = agentrsi_evolution::sign_checkpoint(stream, head, &key, signer.clone(), 1);
    assert!(verify_snapshot_signature(&verifying, stream, version, head, &checkpoint_sig).is_err());

    // The signing message is length-prefixed: no stream/version boundary
    // ambiguity ("task:a"@12 vs "task:a1"@2 style).
    assert_ne!(
        agentrsi_evolution::snapshot_signing_message("task:a", 12, head),
        agentrsi_evolution::snapshot_signing_message("task:a1", 2, head)
    );

    let mut forged = signature;
    forged.signature_hex = "00".repeat(64);
    assert!(verify_snapshot_signature(&verifying, stream, version, head, &forged).is_err());
}
