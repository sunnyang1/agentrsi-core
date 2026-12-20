//! Authoritative CRDT join for capability-derived state.
//!
//! ADR-005: `CRDTState::merge` is the single authoritative semantics. It is
//! the pointwise maximum of four monotonically increasing fields (a join
//! semilattice). Python float confidence is converted with the ADR-003 rule.

use agentrsi_types::{Confidence, Hash256};
use serde::{Deserialize, Serialize};

/// Lattice order: higher means more progressed (Python `StatusOrder`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusOrder {
    #[default]
    Provisional = 1,
    Forked = 2,
    Validated = 3,
    Deprecated = 4,
    Archived = 5,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrdtState {
    pub status: StatusOrder,
    pub confidence: Confidence,
    pub validator_count: u64,
    pub evidence_count: u64,
}

impl Default for CrdtState {
    fn default() -> Self {
        Self {
            status: StatusOrder::Provisional,
            confidence: Confidence::ZERO,
            validator_count: 0,
            evidence_count: 0,
        }
    }
}

impl CrdtState {
    /// Authoritative join. Commutative, associative, idempotent, monotone.
    pub fn merge(&self, other: &Self) -> Self {
        Self {
            status: self.status.max(other.status),
            confidence: self.confidence.max(other.confidence),
            validator_count: self.validator_count.max(other.validator_count),
            evidence_count: self.evidence_count.max(other.evidence_count),
        }
    }

    /// Apply one capability event. Mirrors Python `CRDTState.apply_event`:
    /// status only advances on VALIDATE/FORK/DEPRECATE/ARCHIVE and never
    /// regresses; counters and confidence are monotone maxima/increments.
    pub fn apply_event(&self, event_type: &str, confidence: Confidence) -> Self {
        let status = match event_type {
            "validate" if matches!(self.status, StatusOrder::Provisional | StatusOrder::Forked) => {
                StatusOrder::Validated
            }
            "deprecate" => StatusOrder::Deprecated,
            "fork" if self.status == StatusOrder::Provisional => StatusOrder::Forked,
            "archive" => StatusOrder::Archived,
            _ => self.status,
        };
        Self {
            status,
            confidence: self.confidence.max(confidence),
            validator_count: self.validator_count + u64::from(event_type == "validate"),
            evidence_count: self.evidence_count + u64::from(event_type == "evidence"),
        }
    }

    pub fn is_well_formed(&self) -> bool {
        self.status >= StatusOrder::Provisional
            && self.confidence <= Confidence::ONE
            && self.validator_count <= u64::MAX / 2
            && self.evidence_count <= u64::MAX / 2
    }
}

/// A legacy event carrying just the fields needed by the read-only chain
/// merge. Timestamps are external metadata; duplicate ids are resolved by
/// `(timestamp, hash)` with the hash as a deterministic tie-breaker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainEventRef {
    pub event_id: String,
    pub timestamp: String,
    pub hash: Hash256,
}

/// Read-only merge of legacy chains (Python `merge_event_chains` semantics).
/// Deduplicates by `event_id`, resolving conflicts by later timestamp with a
/// hash tie-breaker, then sorts by `(timestamp, hash)`. This is a projection,
/// not an authoritative state join (ADR-005).
pub fn merge_event_refs<'a>(
    chains: impl IntoIterator<Item = &'a [ChainEventRef]>,
) -> Vec<ChainEventRef> {
    let mut map: std::collections::BTreeMap<String, ChainEventRef> =
        std::collections::BTreeMap::new();
    for chain in chains {
        for event in chain {
            let replace = match map.get(&event.event_id) {
                None => true,
                Some(existing) => {
                    (event.timestamp.as_str(), event.hash)
                        > (existing.timestamp.as_str(), existing.hash)
                }
            };
            if replace {
                map.insert(event.event_id.clone(), event.clone());
            }
        }
    }
    let mut out: Vec<ChainEventRef> = map.into_values().collect();
    out.sort_by(|a, b| (a.timestamp.as_str(), a.hash).cmp(&(b.timestamp.as_str(), b.hash)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_types::Hash256;

    fn state(status: StatusOrder, confidence: u64, validators: u64, evidence: u64) -> CrdtState {
        CrdtState {
            status,
            confidence: Confidence::from_micros(confidence as u32).unwrap(),
            validator_count: validators,
            evidence_count: evidence,
        }
    }

    #[test]
    fn merge_is_commutative_associative_idempotent() {
        let a = state(StatusOrder::Provisional, 100, 1, 0);
        let b = state(StatusOrder::Validated, 300, 2, 1);
        let c = state(StatusOrder::Forked, 200, 0, 4);
        assert_eq!(a.merge(&b), b.merge(&a));
        assert_eq!(a.merge(&b).merge(&c), a.merge(&b.merge(&c)));
        assert_eq!(a.merge(&a), a);
    }

    #[test]
    fn merge_is_monotone_and_preserves_well_formedness() {
        let a = state(StatusOrder::Forked, 200, 1, 1);
        let joined = a.merge(&state(StatusOrder::Archived, 900_000, 9, 9));
        assert!(joined.status >= a.status);
        assert!(joined.confidence >= a.confidence);
        assert!(joined.validator_count >= a.validator_count);
        assert!(joined.evidence_count >= a.evidence_count);
        assert!(joined.is_well_formed());
    }

    #[test]
    fn apply_event_never_regresses() {
        let mut s = CrdtState::default();
        s = s.apply_event("validate", Confidence::from_micros(500_000).unwrap());
        assert_eq!(s.status, StatusOrder::Validated);
        assert_eq!(s.confidence.micros(), 500_000);
        s = s.apply_event("archive", Confidence::ZERO);
        assert_eq!(s.status, StatusOrder::Archived);
        assert_eq!(s.confidence.micros(), 500_000);
    }

    #[test]
    fn legacy_ref_merge_is_commutative_idempotent_and_deterministic() {
        let e = |id: &str, ts: &str, seed: u8| ChainEventRef {
            event_id: id.into(),
            timestamp: ts.into(),
            hash: Hash256::from_bytes([seed; 32]),
        };
        let a = [
            e("e1", "2026-01-01T00:00:00Z", 1),
            e("e2", "2026-01-02T00:00:00Z", 2),
        ];
        let b = [
            e("e1", "2026-01-03T00:00:00Z", 3),
            e("e3", "2026-01-01T00:00:00Z", 4),
        ];
        let left = merge_event_refs([&a[..], &b[..]]);
        let right = merge_event_refs([&b[..], &a[..]]);
        assert_eq!(left, right);
        assert_eq!(merge_event_refs([&left[..], &left[..]]), left);
        assert_eq!(left.len(), 3);
        assert_eq!(left[0].event_id, "e3");
        assert_eq!(left[2].event_id, "e1"); // later duplicate wins
    }
}
