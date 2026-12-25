use super::*;
use agentrsi_evolution::sign_checkpoint;

const LOG_ID: &str = "did:key:test-transparency-log";
const WITNESS_A: &str = "did:key:test-witness-a";
const WITNESS_B: &str = "did:key:test-witness-b";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn keyring(witnesses: &[(&str, u8)]) -> Keyring {
    let mut ring = Keyring::new();
    for (signer, seed) in witnesses {
        ring.insert(*signer, 1, key(*seed).verifying_key());
    }
    ring
}

fn checkpoint(
    id: &str,
    seed: u8,
    witness_seeds: &[(&str, u8)],
) -> (Vec<(String, u64, Hash256)>, Vec<EventSignature>) {
    let heads = vec![(
        format!("task:{id}"),
        1 + seed as u64,
        Hash256::from_bytes([seed; 32]),
    )];
    let digest = checkpoint_digest(&heads).unwrap();
    let signatures = witness_seeds
        .iter()
        .map(|(signer, key_seed)| {
            sign_checkpoint(
                id,
                digest,
                &key(*key_seed),
                ActorId::from_verified(*signer),
                1,
            )
        })
        .collect();
    (heads, signatures)
}

fn build_archive(entries: &[(&str, u8)], witness_seeds: &[(&str, u8)]) -> Archive {
    let mut draft = ArchiveDraft::new(LOG_ID).unwrap();
    for (id, seed) in entries {
        let (heads, sigs) = checkpoint(id, *seed, witness_seeds);
        draft.append(id, heads, sigs).unwrap();
    }
    let root = draft.root().unwrap();
    let size = draft.entries().len() as u64;
    let head_sigs = witness_seeds
        .iter()
        .map(|(signer, key_seed)| {
            sign_tree_head(
                LOG_ID,
                size,
                root,
                &key(*key_seed),
                ActorId::from_verified(*signer),
                1,
            )
        })
        .collect();
    draft.seal(head_sigs).unwrap()
}

fn archive_value(archive: &Archive) -> serde_json::Value {
    serde_json::to_value(archive).unwrap()
}

#[test]
fn signed_archive_verifies_with_quorum() {
    let ring = keyring(&[(WITNESS_A, 11), (WITNESS_B, 12)]);
    let archive = build_archive(
        &[("cp-1", 1), ("cp-2", 2)],
        &[(WITNESS_A, 11), (WITNESS_B, 12)],
    );
    let value = archive_value(&archive);
    let report = verify_archive_value(&value, &ring, 2);
    assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");
    assert_eq!(report.entries_verified, 2);
    assert_eq!(report.entry_witness_signatures_verified, 4);
    assert_eq!(report.tree_head_witness_signatures_verified, 2);
    assert_eq!(report.tree_head_distinct_witnesses, 2);
    assert!(report.first_divergence.is_none());

    // Quorum 3 cannot be met by two witnesses.
    let report = verify_archive_value(&value, &ring, 3);
    assert_eq!(report.status, ArchiveStatus::MissingEvidence);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "insufficient_entry_witnesses"
    );
}

#[test]
fn missing_key_is_missing_evidence_not_pass() {
    let archive = build_archive(&[("cp-1", 1)], &[(WITNESS_A, 11), (WITNESS_B, 12)]);
    let value = archive_value(&archive);
    let partial = keyring(&[(WITNESS_A, 11)]);
    let report = verify_archive_value(&value, &partial, 1);
    assert_eq!(report.status, ArchiveStatus::MissingEvidence);
    assert!(report.evidence_gap.unwrap().contains("missing witness key"));
    let empty = verify_archive_value(&value, &Keyring::new(), 1);
    assert_eq!(empty.status, ArchiveStatus::MissingEvidence);
    assert!(empty.tree_head_witness_signatures_verified == 0);
}

#[test]
fn forged_witness_signature_is_fail() {
    let mut archive = build_archive(&[("cp-1", 1)], &[(WITNESS_A, 11)]);
    archive.entries[0].witness_signatures[0].signature_hex = "00".repeat(64);
    let ring = keyring(&[(WITNESS_A, 11)]);
    let report = verify_archive_value(&archive_value(&archive), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "entry_witness_signature_invalid"
    );
}

#[test]
fn mutating_any_entry_field_breaks_verification() {
    let ring = keyring(&[(WITNESS_A, 11)]);
    let archive = build_archive(&[("cp-1", 1), ("cp-2", 2)], &[(WITNESS_A, 11)]);
    let value = archive_value(&archive);

    let mut changed_heads = value.clone();
    changed_heads["entries"][1]["stream_heads"][0][1] = serde_json::json!(99);
    let report = verify_archive_value(&changed_heads, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "entry_checkpoint_digest_mismatch"
    );

    let mut changed_hash = value.clone();
    changed_hash["entries"][0]["entry_hash"] = serde_json::json!("00".repeat(32));
    let report = verify_archive_value(&changed_hash, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "entry_hash_mismatch"
    );

    let mut swapped = value.clone();
    let first = swapped["entries"][0].clone();
    let second = swapped["entries"][1].clone();
    swapped["entries"][0] = second;
    swapped["entries"][1] = first;
    let report = verify_archive_value(&swapped, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "entry_index_mismatch"
    );

    let mut dropped = value.clone();
    dropped["tree_head"]["tree_size"] = serde_json::json!(3);
    let report = verify_archive_value(&dropped, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "tree_head_size_mismatch"
    );

    let mut bad_root = value.clone();
    bad_root["tree_head"]["root_hash"] = serde_json::json!("11".repeat(32));
    let report = verify_archive_value(&bad_root, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "tree_head_root_mismatch"
    );

    let mut bad_schema = value.clone();
    bad_schema["schema"] = serde_json::json!("agentrsi.transparency-archive.v99");
    let report = verify_archive_value(&bad_schema, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Unsupported);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "unsupported_archive_schema"
    );
}

#[test]
fn duplicate_checkpoint_entry_is_rejected_at_append() {
    let mut draft = ArchiveDraft::new(LOG_ID).unwrap();
    let (heads, sigs) = checkpoint("cp-1", 1, &[(WITNESS_A, 11)]);
    draft.append("cp-1", heads.clone(), sigs.clone()).unwrap();
    assert!(matches!(
        draft.append("cp-1", heads, sigs),
        Err(TransparencyError::DuplicateCheckpoint(_))
    ));
}

#[test]
fn tree_head_signature_is_domain_separated() {
    let root = merkle_root(&[Hash256::from_bytes([7; 32])]).unwrap();
    let signing_key = key(11);
    let header_sig = sign_tree_head(
        LOG_ID,
        1,
        root,
        &signing_key,
        ActorId::from_verified(WITNESS_A),
        1,
    );
    // A checkpoint-domain signature over the same digest must not verify
    // as a tree head signature.
    let checkpoint_sig = sign_checkpoint(
        LOG_ID,
        root,
        &signing_key,
        ActorId::from_verified(WITNESS_A),
        1,
    );
    assert!(
        verify_tree_head_signature(&signing_key.verifying_key(), LOG_ID, 1, root, &header_sig)
            .is_ok()
    );
    assert!(verify_tree_head_signature(
        &signing_key.verifying_key(),
        LOG_ID,
        1,
        root,
        &checkpoint_sig
    )
    .is_err());
    // Different log id / size / root fail.
    assert!(verify_tree_head_signature(
        &signing_key.verifying_key(),
        "did:key:other-log",
        1,
        root,
        &header_sig
    )
    .is_err());
    assert!(
        verify_tree_head_signature(&signing_key.verifying_key(), LOG_ID, 2, root, &header_sig)
            .is_err()
    );
}

#[test]
fn inclusion_and_consistency_evidence_verify_for_growing_archive() {
    let ring = keyring(&[(WITNESS_A, 11), (WITNESS_B, 12)]);
    let archive = build_archive(
        &[("cp-1", 1), ("cp-2", 2), ("cp-3", 3)],
        &[(WITNESS_A, 11), (WITNESS_B, 12)],
    );
    let value = archive_value(&archive);
    let (heads, sigs) = checkpoint("cp-2", 2, &[(WITNESS_A, 11), (WITNESS_B, 12)]);
    let checkpoint_value = serde_json::json!({
        "checkpoint_id": "cp-2",
        "stream_heads": heads,
        "digest": checkpoint_digest(&heads).unwrap(),
        "witness_signatures": sigs,
    });

    // Prior tree head over the first two entries.
    let prior_root = merkle_root(&archive.entry_hashes()[..2]).unwrap();
    let prior_sig = sign_tree_head(
        LOG_ID,
        2,
        prior_root,
        &key(11),
        ActorId::from_verified(WITNESS_A),
        1,
    );
    let prior = serde_json::json!({
        "log_id": LOG_ID,
        "tree_size": 2,
        "root_hash": prior_root,
        "witness_signatures": [prior_sig],
    });

    let report =
        verify_archive_with_evidence(&value, Some(&checkpoint_value), Some(&prior), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");
    let inclusion = report.checkpoint_inclusion.unwrap();
    assert!(inclusion.included && inclusion.verified);
    assert_eq!(inclusion.entry_index, 1);
    assert_eq!(inclusion.tree_size, 3);
    let consistency = report.consistency.unwrap();
    assert!(consistency.verified);
    assert_eq!(consistency.prior_tree_size, 2);
    assert_eq!(consistency.current_tree_size, 3);
    assert!(!consistency.proof.is_empty());
}

#[test]
fn inclusion_rejects_unknown_or_mistyped_checkpoints() {
    let ring = keyring(&[(WITNESS_A, 11)]);
    let archive = build_archive(&[("cp-1", 1)], &[(WITNESS_A, 11)]);
    let value = archive_value(&archive);

    let (heads, sigs) = checkpoint("cp-other", 9, &[(WITNESS_A, 11)]);
    let unknown = serde_json::json!({
        "checkpoint_id": "cp-other",
        "stream_heads": heads,
        "digest": checkpoint_digest(&heads).unwrap(),
        "witness_signatures": sigs,
    });
    let report = verify_archive_with_evidence(&value, Some(&unknown), None, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "checkpoint_not_in_archive"
    );

    let mut wrong_digest = serde_json::json!({
        "checkpoint_id": "cp-1",
        "stream_heads": checkpoint("cp-1", 1, &[(WITNESS_A, 11)]).0,
        "digest": "33".repeat(32),
        "witness_signatures": Vec::<EventSignature>::new(),
    });
    wrong_digest["digest"] = serde_json::json!("33".repeat(32));
    let report = verify_archive_with_evidence(&value, Some(&wrong_digest), None, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "invalid_checkpoint_digest"
    );
}

#[test]
fn consistency_rejects_rollback_equivocation_and_forged_prior_heads() {
    let ring = keyring(&[(WITNESS_A, 11)]);
    let archive = build_archive(&[("cp-1", 1), ("cp-2", 2)], &[(WITNESS_A, 11)]);
    let value = archive_value(&archive);
    let root_two = archive.tree_head.root_hash;

    // Rollback: prior head claims a larger tree.
    let priors_over = serde_json::json!({
        "log_id": LOG_ID,
        "tree_size": 3,
        "root_hash": root_two,
        "witness_signatures": [sign_tree_head(LOG_ID, 3, root_two, &key(11), ActorId::from_verified(WITNESS_A), 1)],
    });
    let report = verify_archive_with_evidence(&value, None, Some(&priors_over), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "tree_head_rollback"
    );

    // Equivocation: same size, different root.
    let wrong_root = Hash256::from_bytes([9; 32]);
    let equivocation = serde_json::json!({
        "log_id": LOG_ID,
        "tree_size": 2,
        "root_hash": wrong_root,
        "witness_signatures": [sign_tree_head(LOG_ID, 2, wrong_root, &key(11), ActorId::from_verified(WITNESS_A), 1)],
    });
    let report = verify_archive_with_evidence(&value, None, Some(&equivocation), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "tree_head_equivocation"
    );

    // Prior head for size 1 with a root that is not the root of entry 0.
    let forged_root = Hash256::from_bytes([8; 32]);
    let forged_prior = serde_json::json!({
        "log_id": LOG_ID,
        "tree_size": 1,
        "root_hash": forged_root,
        "witness_signatures": [sign_tree_head(LOG_ID, 1, forged_root, &key(11), ActorId::from_verified(WITNESS_A), 1)],
    });
    let report = verify_archive_with_evidence(&value, None, Some(&forged_prior), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "consistency_invalid"
    );

    // Unsigned prior head is missing_evidence even if the proof matches.
    let genuine_root = merkle_root(&archive.entry_hashes()[..1]).unwrap();
    let unsigned_prior = serde_json::json!({
        "log_id": LOG_ID,
        "tree_size": 1,
        "root_hash": genuine_root,
        "witness_signatures": [],
    });
    let report = verify_archive_with_evidence(&value, None, Some(&unsigned_prior), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::MissingEvidence);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "missing_prior_tree_head_witnesses"
    );
    assert!(report.consistency.unwrap().verified);

    // Wrong log id fails closed.
    let wrong_log = serde_json::json!({
        "log_id": "did:key:another-log",
        "tree_size": 1,
        "root_hash": genuine_root,
        "witness_signatures": [sign_tree_head("did:key:another-log", 1, genuine_root, &key(11), ActorId::from_verified(WITNESS_A), 1)],
    });
    let report = verify_archive_with_evidence(&value, None, Some(&wrong_log), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "prior_tree_head_log_mismatch"
    );
}

fn v3_heads(seed: u8) -> Vec<CheckpointHeadV3> {
    vec![
        CheckpointHeadV3 {
            tenant: "tenant-a".into(),
            stream_id: "task:shared".into(),
            stream_version: 1,
            head_hash: Hash256::from_bytes([seed; 32]),
        },
        CheckpointHeadV3 {
            tenant: "tenant-b".into(),
            stream_id: "task:shared".into(),
            stream_version: 1,
            head_hash: Hash256::from_bytes([seed + 1; 32]),
        },
    ]
}

fn build_v3_archive() -> ArchiveV3 {
    let heads = v3_heads(1);
    let digest = checkpoint_digest_v3(&heads).unwrap();
    let sigs = vec![agentrsi_evolution::sign_checkpoint_v3(
        "cp-v3",
        digest,
        &key(11),
        ActorId::from_verified(WITNESS_A),
        1,
    )];
    let mut draft = ArchiveDraftV3::new(LOG_ID).unwrap();
    draft.append("cp-v3", heads, sigs).unwrap();
    let root = draft.root().unwrap();
    let size = draft.entries().len() as u64;
    let tree_sigs = vec![sign_tree_head_v3(
        LOG_ID,
        size,
        root,
        &key(11),
        ActorId::from_verified(WITNESS_A),
        1,
    )];
    draft.seal(tree_sigs).unwrap()
}

#[test]
fn v3_archive_is_tenant_bound_and_order_independent() {
    let ring = keyring(&[(WITNESS_A, 11)]);
    let archive = build_v3_archive();
    let value = serde_json::to_value(&archive).unwrap();
    let report = verify_archive_value(&value, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");

    // Reordering V3 heads leaves the canonical digest unchanged, so the
    // same signed entry and inclusion proof remain valid.
    let mut reordered = value.clone();
    reordered["entries"][0]["stream_heads"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let report = verify_archive_value(&reordered, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");

    // The same stream id/version under tenant A and B cannot collapse:
    // changing only a tenant field invalidates the entry digest and the
    // previous signed commitment.
    let mut changed = value.clone();
    changed["entries"][0]["stream_heads"][0]["tenant"] = serde_json::json!("tenant-c");
    let report = verify_archive_value(&changed, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "entry_checkpoint_digest_mismatch"
    );

    // A signed checkpoint and its inclusion proof for tenant A do not
    // verify when the tenant is changed.
    let heads = v3_heads(1);
    let digest = checkpoint_digest_v3(&heads).unwrap();
    let signatures = vec![agentrsi_evolution::sign_checkpoint_v3(
        "cp-v3",
        digest,
        &key(11),
        ActorId::from_verified(WITNESS_A),
        1,
    )];
    let checkpoint = serde_json::json!({
        "checkpoint_version": 3,
        "checkpoint_id": "cp-v3",
        "stream_heads": heads,
        "digest": digest.to_hex(),
        "witness_signatures": signatures,
    });
    let report = verify_archive_with_evidence(&value, Some(&checkpoint), None, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");
    assert!(report.checkpoint_inclusion.unwrap().verified);
    let mut changed_checkpoint = checkpoint.clone();
    changed_checkpoint["stream_heads"][0]["tenant"] = serde_json::json!("tenant-z");
    let report = verify_archive_with_evidence(&value, Some(&changed_checkpoint), None, &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "invalid_checkpoint_digest"
    );
}

#[test]
fn legacy_v2_archive_with_ambiguous_tenant_identity_is_unsupported() {
    let heads = vec![
        (
            "task:shared".to_string(),
            1u64,
            Hash256::from_bytes([1; 32]),
        ),
        (
            "task:shared".to_string(),
            1u64,
            Hash256::from_bytes([2; 32]),
        ),
    ];
    let digest = checkpoint_digest(&heads).unwrap();
    let sigs = vec![sign_checkpoint(
        "cp-legacy",
        digest,
        &key(11),
        ActorId::from_verified(WITNESS_A),
        1,
    )];
    let mut draft = ArchiveDraft::new(LOG_ID).unwrap();
    draft.append("cp-legacy", heads, sigs).unwrap();
    let root = draft.root().unwrap();
    let tree_sigs = vec![sign_tree_head(
        LOG_ID,
        1,
        root,
        &key(11),
        ActorId::from_verified(WITNESS_A),
        1,
    )];
    let archive = draft.seal(tree_sigs).unwrap();
    let ring = keyring(&[(WITNESS_A, 11)]);
    let report = verify_archive_value(&serde_json::to_value(&archive).unwrap(), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Unsupported);
    assert_eq!(
        report.first_divergence.unwrap()["error_code"],
        "ambiguous_tenant_identity"
    );
}
