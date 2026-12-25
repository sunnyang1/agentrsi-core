use super::*;
use agentrsi_crypto::{generate_signing_key, sign_event_hash_for};
use agentrsi_types::*;

fn signed_event(
    version: u64,
    payload: EventPayload,
    prev: Option<(EventId, Hash256)>,
    key: Option<&ed25519_dalek::SigningKey>,
    key_version: u32,
) -> EventEnvelope {
    let (previous_event_id, previous_hash) = match prev {
        Some((id, hash)) => (Some(id), Some(hash)),
        None => (None, None),
    };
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
        command_id: CommandId::from_verified(format!("cmd-{version}")),
        policy_ref: None,
        previous_event_id,
        previous_hash,
        payload,
    };
    let hash = agentrsi_crypto::event_hash_v2(&content).unwrap();
    let signatures = match key {
        Some(key) => vec![sign_event_hash_for(
            key,
            ActorId::from_verified("did:key:signer"),
            key_version,
            hash,
        )],
        None => vec![],
    };
    EventEnvelope {
        content,
        hash,
        signatures,
    }
}

fn created(
    version: u64,
    prev: Option<(EventId, Hash256)>,
    key: Option<&ed25519_dalek::SigningKey>,
    kv: u32,
) -> EventEnvelope {
    signed_event(
        version,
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
        prev,
        key,
        kv,
    )
}

fn options<'a>(ring: &'a Keyring, mode: AuditMode) -> VerifyOptions<'a> {
    VerifyOptions {
        from: StreamVersion::ZERO,
        to: None,
        keyring: ring,
        policy: None,
        tenant: None,
        mode,
    }
}

#[test]
fn verify_jsonl_groups_multi_event_stream() {
    let key = generate_signing_key();
    let first = created(1, None, Some(&key), 1);
    let second = signed_event(
        2,
        EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did: "worker".into(),
            resource: None,
        }),
        Some((first.content.event_id.clone(), first.hash)),
        Some(&key),
        1,
    );
    let lines: Vec<String> = [first, second]
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();
    let mut ring = Keyring::new();
    ring.insert("did:key:signer", 1, key.verifying_key());
    let reports = verify_jsonl(&lines, &options(&ring, AuditMode::Full)).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].status, AuditStatus::Pass);
    assert_eq!(reports[0].event_count, 2);
    assert_eq!(reports[0].signature_summary.verified, 2);

    // Hash-only legacy mode passes unsigned events but is clearly marked.
    let unsigned: Vec<String> = lines
        .iter()
        .map(|line| {
            let mut e: EventEnvelope = serde_json::from_str(line).unwrap();
            e.signatures.clear();
            serde_json::to_string(&e).unwrap()
        })
        .collect();
    let no_keys = Keyring::new();
    let legacy = verify_jsonl(&unsigned, &options(&no_keys, AuditMode::HashOnly)).unwrap();
    assert_eq!(legacy[0].status, AuditStatus::Pass);
    assert_eq!(legacy[0].mode, AuditMode::HashOnly);
    let full = verify_jsonl(&unsigned, &options(&no_keys, AuditMode::Full)).unwrap();
    assert_eq!(full[0].status, AuditStatus::MissingEvidence);
}

fn rehome_tenant(event: EventEnvelope, tenant: &str, event_id: &str) -> EventEnvelope {
    let mut event = event;
    event.content.tenant = TenantId::from_verified(tenant);
    event.content.event_id = EventId::from_verified(event_id);
    event.hash = agentrsi_crypto::event_hash_v2(&event.content).unwrap();
    event
}

#[test]
fn verify_jsonl_groups_same_stream_id_by_tenant_and_reports_tenant() {
    // Two tenants reuse the same stream id, version and even event id.
    // The complete stream identity is `(tenant, stream_id)`; neither
    // verification nor report ordering may mix or collapse them.
    let tenant_a = rehome_tenant(created(1, None, None, 1), "tenant-a", "evt-shared-1");
    let tenant_b = rehome_tenant(created(1, None, None, 1), "tenant-b", "evt-shared-1");
    assert_eq!(tenant_a.content.event_id, tenant_b.content.event_id);
    assert_ne!(tenant_a.hash, tenant_b.hash);
    let stream = StreamId::task("t1");
    let lines_a = serde_json::to_string(&tenant_a).unwrap();
    let lines_b = serde_json::to_string(&tenant_b).unwrap();
    let ring = Keyring::new();

    for input in [
        vec![lines_a.clone(), lines_b.clone()],
        vec![lines_b.clone(), lines_a.clone()],
    ] {
        let reports = verify_jsonl(&input, &options(&ring, AuditMode::HashOnly)).unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].tenant, "tenant-a");
        assert_eq!(reports[0].stream_id, stream.to_string());
        assert_eq!(reports[0].status, AuditStatus::Pass);
        assert_eq!(reports[0].head_hash, tenant_a.hash);
        assert_eq!(reports[1].tenant, "tenant-b");
        assert_eq!(reports[1].stream_id, stream.to_string());
        assert_eq!(reports[1].status, AuditStatus::Pass);
        assert_eq!(reports[1].head_hash, tenant_b.hash);
    }

    // Explicit tenant selection sees only that tenant's stream.
    let selected_tenant = TenantId::from_verified("tenant-a");
    let selected = VerifyOptions {
        tenant: Some(&selected_tenant),
        ..options(&ring, AuditMode::HashOnly)
    };
    let reports = verify_jsonl(std::slice::from_ref(&lines_a), &selected).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].tenant, "tenant-a");
    assert_eq!(reports[0].head_hash, tenant_a.hash);

    // Direct verification of a mixed input without a tenant selector is
    // ambiguous and must fail closed rather than pick the first tenant.
    let err = verify_stream(
        &stream,
        &[tenant_a, tenant_b],
        &options(&ring, AuditMode::HashOnly),
    )
    .unwrap_err();
    assert!(matches!(err, AuditError::AmbiguousTenant { .. }));
}

#[test]
fn verify_stream_evidence_modes_fail_closed() {
    let key = generate_signing_key();
    let event = created(1, None, Some(&key), 1);
    let stream = StreamId::task("t1");
    let no_keys = Keyring::new();
    let mut hash_only = options(&no_keys, AuditMode::HashOnly);

    // AR-AUD-01 missing public key -> missing_evidence.
    let empty = Keyring::new();
    let full_empty = VerifyOptions {
        keyring: &empty,
        mode: AuditMode::Full,
        ..hash_only
    };
    let report = verify_stream(&stream, std::slice::from_ref(&event), &full_empty).unwrap();
    assert_eq!(report.status, AuditStatus::MissingEvidence);
    assert_eq!(report.signature_summary.missing_key, 1);

    // AR-AUD-04 wrong key version does not fall back to other versions.
    let mut wrong_version = Keyring::new();
    wrong_version.insert("did:key:signer", 2, key.verifying_key());
    let opts = VerifyOptions {
        keyring: &wrong_version,
        mode: AuditMode::Full,
        ..hash_only
    };
    let report = verify_stream(&stream, std::slice::from_ref(&event), &opts).unwrap();
    assert_eq!(report.status, AuditStatus::MissingEvidence);

    // AR-AUD-02 bad signature -> fail.
    let mut tampered = event.clone();
    tampered.signatures[0].signature_hex = "00".repeat(64);
    let mut ring = Keyring::new();
    ring.insert("did:key:signer", 1, key.verifying_key());
    let opts = VerifyOptions {
        keyring: &ring,
        mode: AuditMode::Full,
        ..hash_only
    };
    let report = verify_stream(&stream, &[tampered], &opts).unwrap();
    assert_eq!(report.status, AuditStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap().error_code,
        "signature_invalid"
    );

    // AR-AUD-05 valid signature -> pass and verified count.
    let report = verify_stream(&stream, std::slice::from_ref(&event), &opts).unwrap();
    assert_eq!(report.status, AuditStatus::Pass);
    assert_eq!(report.signature_summary.verified, 1);

    // AR-AUD-03 policy requires signature but signed event uses missing key.
    let policy = PolicySnapshot {
        policy_ref: PolicyRef {
            policy_id: PolicyId::from_verified("p"),
            version: PolicyVersion(1),
            content_hash: Hash256::from_bytes([1; 32]),
            ruleset_hash: Hash256::ZERO,
        },
        rules: serde_json::json!({"require_signatures": true}),
    };
    let unsigned = created(1, None, None, 1);
    hash_only.policy = Some(&policy);
    let report = verify_stream(&stream, &[unsigned], &hash_only).unwrap();
    assert_eq!(report.status, AuditStatus::MissingEvidence);
    assert!(report.evidence_gap.unwrap().contains("signature"));

    // AR-AUD-06 explicit legacy hash-only mode passes unsigned fixture.
    let unsigned = created(1, None, None, 1);
    let report =
        verify_stream(&stream, &[unsigned], &options(&empty, AuditMode::HashOnly)).unwrap();
    assert_eq!(report.status, AuditStatus::Pass);
    assert_eq!(report.mode, AuditMode::HashOnly);
    assert_eq!(report.signature_summary.verified, 0);
}

#[test]
fn verify_stream_rejects_policy_mismatch() {
    let event = created(1, None, None, 1);
    let reference = PolicyRef {
        policy_id: PolicyId::from_verified("adl-task-governance"),
        version: PolicyVersion(1),
        content_hash: Hash256::from_bytes([1; 32]),
        ruleset_hash: Hash256::ZERO,
    };
    let mut with_policy = event.clone();
    with_policy.content.policy_ref = Some(reference);
    with_policy.hash = agentrsi_crypto::event_hash_v2(&with_policy.content).unwrap();
    let other = PolicySnapshot {
        policy_ref: PolicyRef {
            policy_id: PolicyId::from_verified("other-policy"),
            version: PolicyVersion(1),
            content_hash: Hash256::from_bytes([1; 32]),
            ruleset_hash: Hash256::ZERO,
        },
        rules: serde_json::json!({}),
    };
    let ring = Keyring::new();
    let options = VerifyOptions {
        from: StreamVersion(1),
        to: None,
        keyring: &ring,
        policy: Some(&other),
        tenant: None,
        mode: AuditMode::HashOnly,
    };
    let report = verify_stream(&StreamId::task("t1"), &[with_policy], &options).unwrap();
    assert_eq!(report.status, AuditStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap().error_code,
        "policy_ref_mismatch"
    );
}

#[test]
fn verify_stream_detects_tampered_hash() {
    let mut event = created(1, None, None, 1);
    let ring = Keyring::new();
    let options = options(&ring, AuditMode::HashOnly);
    assert_eq!(
        verify_stream(
            &StreamId::task("t1"),
            std::slice::from_ref(&event),
            &options
        )
        .unwrap()
        .status,
        AuditStatus::Pass
    );
    event.hash = Hash256::from_bytes([9; 32]);
    let report = verify_stream(&StreamId::task("t1"), &[event], &options).unwrap();
    assert_eq!(report.status, AuditStatus::Fail);
    assert_eq!(report.first_divergence.unwrap().error_code, "hash_mismatch");
}
