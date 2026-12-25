use super::*;

#[test]
fn confirm_requires_replay_match() {
    assert!(check_verdict_consistent(&AttestVerdict::Confirm, "replay", Some(true), false).is_ok());
    assert!(
        check_verdict_consistent(&AttestVerdict::Confirm, "replay", Some(false), true).is_err()
    );
}

#[test]
fn challenge_phase_fields_are_enforced() {
    let mut fields: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    assert!(validate_challenge_fields(ChallengePhase::Open, &fields).is_err());
    fields.insert("seed_commitment".into());
    fields.insert("reveal_deadline".into());
    fields.insert("response_window_s".into());
    assert!(validate_challenge_fields(ChallengePhase::Open, &fields).is_ok());
    assert!(validate_challenge_fields(ChallengePhase::Reveal, &fields).is_err());
}

#[test]
fn receipt_requires_governance_anchor() {
    let receipt = ExecutionReceipt {
        execution_id: "e1".into(),
        input_commitment: Hash256::from_bytes([1; 32]),
        output_commitment: Hash256::from_bytes([2; 32]),
        governance_anchor: Hash256::ZERO,
        attestation_root: Hash256::ZERO,
    };
    assert!(verify_receipt(&receipt).is_err());
}

#[test]
fn refute_requires_evidence() {
    assert!(check_verdict_consistent(&AttestVerdict::Refute, "manual", None, true).is_ok());
    assert!(check_verdict_consistent(&AttestVerdict::Refute, "manual", None, false).is_err());
}
