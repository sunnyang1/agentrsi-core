//! P0-04 evidence levels, signatures, keyring and checkpoint fail-closed.
//! AR-AUD-01 .. AR-AUD-06 (ADR-011 §4).

use agentrsi_audit::{verify_jsonl, verify_stream, AuditMode, AuditStatus, Keyring, VerifyOptions};
use agentrsi_crypto::{generate_signing_key, public_key_hex, sign_event_hash_for};
use agentrsi_evolution::{checkpoint_digest, sign_checkpoint, verify_checkpoint_signature};
use agentrsi_types::*;
use ed25519_dalek::SigningKey;

fn signed_event(
    version: u64,
    payload: EventPayload,
    policy_ref: Option<PolicyRef>,
    key: Option<&SigningKey>,
    key_version: u32,
) -> EventEnvelope {
    let content = EventContent {
        schema_version: SchemaVersion::V2,
        stream_id: StreamId::task("aud-1"),
        stream_version: StreamVersion(version),
        event_id: EventId::from_verified(format!("evt-{version}")),
        event_type: payload.event_type().into(),
        actor: ActorId::from_verified("planner"),
        tenant: TenantId::from_verified("research"),
        recorded_at: "2026-01-01T00:00:00Z".into(),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        command_id: CommandId::from_verified(format!("cmd-{version}")),
        policy_ref,
        previous_event_id: None,
        previous_hash: None,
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

fn created(policy_ref: Option<PolicyRef>, key: Option<&SigningKey>, kv: u32) -> EventEnvelope {
    signed_event(
        1,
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
        policy_ref,
        key,
        kv,
    )
}

fn policy_ref() -> PolicyRef {
    PolicyRef {
        policy_id: PolicyId::from_verified("adl-task-governance"),
        version: PolicyVersion(1),
        content_hash: Hash256::from_bytes([3; 32]),
        ruleset_hash: Hash256::ZERO,
    }
}

fn snapshot(rules: serde_json::Value) -> PolicySnapshot {
    PolicySnapshot {
        policy_ref: policy_ref(),
        rules,
    }
}

fn options<'a>(
    ring: &'a Keyring,
    policy: Option<&'a PolicySnapshot>,
    mode: AuditMode,
) -> VerifyOptions<'a> {
    VerifyOptions {
        from: StreamVersion::ZERO,
        to: None,
        keyring: ring,
        policy,
        tenant: None,
        mode,
    }
}

fn ring_with(key: &SigningKey, signer: &str, key_version: u32) -> Keyring {
    let mut ring = Keyring::new();
    ring.insert(signer, key_version, key.verifying_key());
    ring
}

#[test]
fn ar_aud_01_missing_public_key_is_missing_evidence_not_pass() {
    let key = generate_signing_key();
    let event = created(None, Some(&key), 1);
    let stream = StreamId::task("aud-1");
    let empty = Keyring::new();
    let report = verify_stream(&stream, &[event], &options(&empty, None, AuditMode::Full)).unwrap();
    assert_eq!(report.status, AuditStatus::MissingEvidence);
    assert_eq!(report.signature_summary.missing_key, 1);
    assert!(report.evidence_gap.unwrap().contains("missing_public_key"));
}

#[test]
fn ar_aud_02_invalid_signature_is_fail_with_located_divergence() {
    let key = generate_signing_key();
    let mut tampered = created(None, Some(&key), 1);
    tampered.signatures[0].signature_hex = "00".repeat(64);
    let ring = ring_with(&key, "did:key:signer", 1);
    let report = verify_stream(
        &StreamId::task("aud-1"),
        &[tampered],
        &options(&ring, None, AuditMode::Full),
    )
    .unwrap();
    assert_eq!(report.status, AuditStatus::Fail);
    let divergence = report.first_divergence.expect("divergence located");
    assert_eq!(divergence.error_code, "signature_invalid");
    assert_eq!(divergence.event_id, "evt-1");
    assert_eq!(divergence.stream_version, StreamVersion(1));
    assert_eq!(report.signature_summary.failed, 1);
}

#[test]
fn ar_aud_03_policy_required_signature_unsigned_is_missing_evidence() {
    let pref = policy_ref();
    let event = created(Some(pref), None, 1);
    let stream = StreamId::task("aud-1");
    let empty = Keyring::new();
    let rules = [
        serde_json::json!({"require_signatures": true}),
        serde_json::json!({"signature_policy": {"required": true}}),
    ];
    for rule in rules {
        let p = snapshot(rule);
        let report = verify_stream(
            &stream,
            std::slice::from_ref(&event),
            &options(&empty, Some(&p), AuditMode::Full),
        )
        .unwrap();
        assert_eq!(report.status, AuditStatus::MissingEvidence, "rule {p:?}");
        let gap = report.evidence_gap.unwrap();
        assert!(
            gap.contains("signature") || gap.contains("unsigned"),
            "gap {gap}"
        );
        assert!(report.signature_summary.unsigned >= 1);
    }
}

#[test]
fn ar_aud_04_wrong_key_version_never_falls_back() {
    let key = generate_signing_key();
    let event = created(None, Some(&key), 1);
    let ring = ring_with(&key, "did:key:signer", 2);
    let report = verify_stream(
        &StreamId::task("aud-1"),
        &[event],
        &options(&ring, None, AuditMode::Full),
    )
    .unwrap();
    assert_eq!(report.status, AuditStatus::MissingEvidence);
    assert_eq!(report.signature_summary.verified, 0);
    assert_eq!(report.signature_summary.missing_key, 1);
}

#[test]
fn ar_aud_05_full_signed_stream_passes_only_with_matching_keyring() {
    let key = generate_signing_key();
    let event = created(Some(policy_ref()), Some(&key), 1);
    let p = snapshot(serde_json::json!({"require_signatures": true}));
    let ring = ring_with(&key, "did:key:signer", 1);
    let report = verify_stream(
        &StreamId::task("aud-1"),
        &[event],
        &options(&ring, Some(&p), AuditMode::Full),
    )
    .unwrap();
    assert_eq!(report.status, AuditStatus::Pass);
    assert_eq!(report.mode, AuditMode::Full);
    assert_eq!(report.signature_summary.verified, 1);
    assert_eq!(report.signature_summary.missing_key, 0);
    assert_eq!(report.signature_summary.failed, 0);
    assert_eq!(report.policy_summary.missing_policy, 0);
}

#[test]
fn ar_aud_06_hash_only_is_explicit_legacy_mode() {
    let event = created(None, None, 1);
    let empty = Keyring::new();
    let stream = StreamId::task("aud-1");
    let legacy = verify_stream(
        &stream,
        std::slice::from_ref(&event),
        &options(&empty, None, AuditMode::HashOnly),
    )
    .unwrap();
    assert_eq!(legacy.status, AuditStatus::Pass);
    assert_eq!(legacy.mode, AuditMode::HashOnly);
    assert_eq!(legacy.signature_summary.verified, 0);
    assert_eq!(legacy.signature_summary.unsigned, 1);

    let full = verify_stream(&stream, &[event], &options(&empty, None, AuditMode::Full)).unwrap();
    assert_eq!(full.status, AuditStatus::MissingEvidence);
    assert_eq!(full.mode, AuditMode::Full);
}

#[test]
fn ar_aud_07_policy_ref_without_snapshot_or_with_mismatch_fails_closed() {
    let event = created(Some(policy_ref()), None, 1);
    let empty = Keyring::new();
    let stream = StreamId::task("aud-1");
    let missing = verify_stream(
        &stream,
        std::slice::from_ref(&event),
        &options(&empty, None, AuditMode::HashOnly),
    )
    .unwrap();
    assert_eq!(missing.status, AuditStatus::MissingEvidence);
    assert_eq!(missing.policy_summary.missing_policy, 1);

    let other = PolicySnapshot {
        policy_ref: PolicyRef {
            policy_id: PolicyId::from_verified("other"),
            ..policy_ref()
        },
        rules: serde_json::json!({}),
    };
    let mismatch = verify_stream(
        &stream,
        &[event],
        &options(&empty, Some(&other), AuditMode::HashOnly),
    )
    .unwrap();
    assert_eq!(mismatch.status, AuditStatus::Fail);
    assert_eq!(
        mismatch.first_divergence.unwrap().error_code,
        "policy_ref_mismatch"
    );
}

#[test]
fn ar_aud_08_keyring_json_and_malformed_jsonl_are_explicit() {
    let key = generate_signing_key();
    let event = created(None, Some(&key), 1);
    let stream = StreamId::task("aud-1");

    // Map form: {"did:key:signer": {"1": "<public_key_hex>"}}.
    let map_form = serde_json::json!({
        "did:key:signer": {"1": public_key_hex(&key)}
    });
    let ring = Keyring::from_json(&map_form).unwrap();
    assert_eq!(ring.len(), 1);
    let report = verify_stream(
        &stream,
        std::slice::from_ref(&event),
        &options(&ring, None, AuditMode::Full),
    )
    .unwrap();
    assert_eq!(report.status, AuditStatus::Pass);

    // Array form: {"keys":[{"signer","key_version","public_key"}]}.
    let array_form = serde_json::json!({
        "keys": [{
            "signer": "did:key:signer",
            "key_version": 1,
            "public_key": public_key_hex(&key),
        }]
    });
    let ring = Keyring::from_json(&array_form).unwrap();
    assert_eq!(ring.len(), 1);

    // Invalid public key is a hard error, not a skipped entry.
    let bad = serde_json::json!({"keys": [{
        "signer": "did:key:signer",
        "key_version": 1,
        "public_key": "zz",
    }]});
    assert!(Keyring::from_json(&bad).is_err());

    // Malformed JSONL line is reported as unsupported, never dropped.
    let lines = vec![
        serde_json::to_string(&event).unwrap(),
        "not-json".to_string(),
    ];
    let reports = verify_jsonl(&lines, &options(&ring, None, AuditMode::Full)).unwrap();
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().any(|r| r.status == AuditStatus::Pass));
    let unsupported = reports
        .iter()
        .find(|r| r.status == AuditStatus::Unsupported)
        .expect("malformed line reported");
    assert_eq!(
        unsupported.first_divergence.as_ref().unwrap().error_code,
        "malformed_jsonl"
    );
}

#[test]
fn ar_aud_09_checkpoint_witness_signatures_bind_id_and_digest() {
    let key = generate_signing_key();
    let heads = vec![
        ("task:a".to_string(), 2, Hash256::from_bytes([1; 32])),
        ("task:b".to_string(), 1, Hash256::from_bytes([2; 32])),
    ];
    let digest = checkpoint_digest(&heads).unwrap();
    let signer = ActorId::from_verified("did:key:witness");
    let signature = sign_checkpoint("cp-1", digest, &key, signer.clone(), 1);
    let ring = ring_with(&key, "did:key:witness", 1);
    let verifying = ring.lookup(signer.as_str(), 1).unwrap();
    assert!(verify_checkpoint_signature(verifying, "cp-1", digest, &signature).is_ok());

    // Same signature does not verify for a different checkpoint id or digest.
    assert!(verify_checkpoint_signature(verifying, "cp-2", digest, &signature).is_err());
    assert!(verify_checkpoint_signature(
        verifying,
        "cp-1",
        Hash256::from_bytes([9; 32]),
        &signature
    )
    .is_err());

    // A missing key version is missing evidence, never fallback.
    assert!(ring.lookup("did:key:witness", 2).is_none());
    let mut forged = signature;
    forged.signature_hex = "11".repeat(64);
    assert!(verify_checkpoint_signature(verifying, "cp-1", digest, &forged).is_err());
}
