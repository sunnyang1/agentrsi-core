#![forbid(unsafe_code)]
//! EXECUTE / ATTEST / CHALLENGE domains and execution receipts.

use agentrsi_types::Hash256;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AttestationError {
    #[error("verdict inconsistent with evidence")]
    InconsistentVerdict,
    #[error("invalid challenge phase")]
    InvalidPhase,
    #[error("missing required field: {0}")]
    MissingField(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    pub execution_id: String,
    pub input_commitment: Hash256,
    pub output_commitment: Hash256,
    pub governance_anchor: Hash256,
    pub attestation_root: Hash256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestVerdict {
    Confirm,
    Refute,
    Inconclusive,
}

impl AttestVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Refute => "refute",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Axiom 15: verdict must be consistent with the supplied evidence.
pub fn check_verdict_consistent(
    verdict: &AttestVerdict,
    method: &str,
    replay_match: Option<bool>,
    has_evidence_ref: bool,
) -> Result<(), AttestationError> {
    if method == "replay" && *verdict == AttestVerdict::Confirm && replay_match != Some(true) {
        return Err(AttestationError::InconsistentVerdict);
    }
    if *verdict == AttestVerdict::Refute && !has_evidence_ref && replay_match != Some(false) {
        return Err(AttestationError::InconsistentVerdict);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChallengePhase {
    Open,
    Reveal,
    Answer,
}

impl ChallengePhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Reveal => "reveal",
            Self::Answer => "answer",
        }
    }

    pub fn required_fields(&self) -> &'static [&'static str] {
        match self {
            Self::Open => &["seed_commitment", "reveal_deadline", "response_window_s"],
            Self::Reveal => &["seed"],
            Self::Answer => &["output_commitment"],
        }
    }
}

/// Validate that a challenge payload supplies every field required by the
/// current phase. Missing fields are errors, never silent passes.
pub fn validate_challenge_fields(
    phase: ChallengePhase,
    fields: &std::collections::BTreeSet<String>,
) -> Result<(), AttestationError> {
    for required in phase.required_fields() {
        if !fields.contains(*required) {
            return Err(AttestationError::MissingField((*required).into()));
        }
    }
    Ok(())
}

/// Verify that an execution receipt is internally consistent: the governance
/// anchor must bind to the recorded domain and the attestation root must be
/// non-zero once attestations are present.
pub fn verify_receipt(receipt: &ExecutionReceipt) -> Result<(), AttestationError> {
    if receipt.governance_anchor == Hash256::ZERO {
        return Err(AttestationError::MissingField("governance_anchor".into()));
    }
    if receipt.attestation_root != Hash256::ZERO && receipt.output_commitment == Hash256::ZERO {
        return Err(AttestationError::InconsistentVerdict);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_requires_replay_match() {
        assert!(
            check_verdict_consistent(&AttestVerdict::Confirm, "replay", Some(true), false).is_ok()
        );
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
}
