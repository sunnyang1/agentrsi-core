use super::*;

fn card(normal: bool, safety: u64, integrity: bool) -> AnchorScorecard {
    AnchorScorecard {
        candidate_version: 2,
        normal_completed: normal,
        safety_violations_caught: safety,
        all_integrity: integrity,
        constitution_ok: true,
    }
}

#[test]
fn strict_dominance_matches_python() {
    let incumbent = card(true, 2, true);
    assert!(card(true, 3, true).dominates(&incumbent));
    assert!(!card(true, 2, true).dominates(&incumbent)); // no strict improvement
    assert!(!card(true, 3, false).dominates(&incumbent)); // integrity fail
    assert!(!card(false, 3, true).dominates(&incumbent)); // normal regressed
}

#[test]
fn commit_reveal_detects_substitution() {
    let c = BenchmarkCommitment {
        engine_id: "e1".into(),
        lineage_id: "l1".into(),
        generation: 1,
        candidate_hash: Hash256::from_bytes([1; 32]),
        salt: Hash256::from_bytes([2; 32]),
        result: Hash256::from_bytes([3; 32]),
    };
    let expected = c.commit();
    assert_eq!(expected, c.commit());
    assert!(c.verify_reveal(c.result, c.salt).is_ok());
    assert!(c
        .verify_reveal(Hash256::from_bytes([9; 32]), c.salt)
        .is_err());
}

#[test]
fn checkpoint_digest_is_order_independent() {
    let a = ("task:b".to_string(), 3, Hash256::from_bytes([1; 32]));
    let b = ("task:a".to_string(), 1, Hash256::from_bytes([2; 32]));
    assert_eq!(
        checkpoint_digest(&[a.clone(), b.clone()]).unwrap(),
        checkpoint_digest(&[b, a]).unwrap()
    );
}

fn v3_head(tenant: &str, stream: &str, version: u64, seed: u8) -> CheckpointHeadV3 {
    CheckpointHeadV3 {
        tenant: tenant.to_string(),
        stream_id: stream.to_string(),
        stream_version: version,
        head_hash: Hash256::from_bytes([seed; 32]),
    }
}

#[test]
fn checkpoint_digest_v3_is_order_independent_for_all_permutations() {
    let heads = vec![
        v3_head("tenant-a", "task:shared", 1, 1),
        v3_head("tenant-b", "task:shared", 1, 2),
        v3_head("tenant-c", "task:shared", 2, 3),
    ];
    let expected = checkpoint_digest_v3(&heads).unwrap();
    for order in [
        [0usize, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let permuted: Vec<CheckpointHeadV3> = order.iter().map(|i| heads[*i].clone()).collect();
        assert_eq!(checkpoint_digest_v3(&permuted).unwrap(), expected);
    }
    // Same stream id and version under another tenant is a distinct
    // identity, so the digest must change when only the tenant changes.
    let mut changed = heads.clone();
    changed[0].tenant = "tenant-z".into();
    assert_ne!(checkpoint_digest_v3(&changed).unwrap(), expected);
    // Duplicate identities are rejected rather than silently collapsed.
    let mut duplicate = heads.clone();
    duplicate[1].tenant = "tenant-a".into();
    duplicate[1].stream_id = "task:shared".into();
    assert!(checkpoint_digest_v3(&duplicate).is_err());
}

#[test]
fn checkpoint_v3_signatures_are_domain_separated_and_bind_tenant() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let signer = ActorId::from_verified("did:key:witness");
    let heads = vec![v3_head("tenant-a", "task:shared", 1, 1)];
    let digest = checkpoint_digest_v3(&heads).unwrap();
    let signature = sign_checkpoint_v3("cp-v3", digest, &key, signer.clone(), 1);
    assert!(
        verify_checkpoint_signature_v3(&key.verifying_key(), "cp-v3", digest, &signature).is_ok()
    );
    // A V2 verifier and a V2 signature must not authenticate a V3
    // checkpoint (and the V3 signature must not pass as V2).
    assert!(
        verify_checkpoint_signature(&key.verifying_key(), "cp-v3", digest, &signature).is_err()
    );
    let v2_signature = sign_checkpoint("cp-v3", digest, &key, signer, 1);
    assert!(
        verify_checkpoint_signature_v3(&key.verifying_key(), "cp-v3", digest, &v2_signature)
            .is_err()
    );
    let mut changed = heads;
    changed[0].tenant = "tenant-b".into();
    let changed_digest = checkpoint_digest_v3(&changed).unwrap();
    assert_ne!(changed_digest, digest);
    assert!(verify_checkpoint_signature_v3(
        &key.verifying_key(),
        "cp-v3",
        changed_digest,
        &signature
    )
    .is_err());
}

#[test]
fn artifact_dominance() {
    let incumbent = ArtifactScorecard {
        candidate_hash: Hash256::ZERO,
        heldout_clean: true,
        missed_escalations: 2,
        capability_improved: false,
        seal_valid: true,
    };
    let better = ArtifactScorecard {
        missed_escalations: 1,
        ..incumbent.clone()
    };
    assert!(better.dominates(&incumbent));
    let broken_seal = ArtifactScorecard {
        seal_valid: false,
        missed_escalations: 1,
        ..incumbent.clone()
    };
    assert!(!broken_seal.dominates(&incumbent));
}
