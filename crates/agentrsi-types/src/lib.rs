#![forbid(unsafe_code)]
//! Core value types for the AgentRSI authoritative kernel.
//!
//! This crate contains no IO, no clock access and no randomness. Every
//! identifier, timestamp and hash entering the kernel is supplied by the
//! runtime through [`CommandContext`].

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Newtypes
// ---------------------------------------------------------------------------

/// Maximum length of a string-backed identifier (schema v1/v2 constraint).
pub const MAX_ID_LEN: usize = 128;

/// Error returned when a string does not satisfy the ID schema.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid {kind}: {reason}")]
pub struct IdError {
    pub kind: &'static str,
    pub reason: String,
}

fn validate_id(kind: &'static str, value: &str) -> Result<(), IdError> {
    if value.is_empty() {
        return Err(IdError {
            kind,
            reason: "empty".into(),
        });
    }
    if value.len() > MAX_ID_LEN {
        return Err(IdError {
            kind,
            reason: "too long".into(),
        });
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(IdError {
            kind,
            reason: "control character".into(),
        });
    }
    Ok(())
}

macro_rules! string_newtype {
    ($name:ident, $kind:expr) => {
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
                let value = value.into();
                validate_id($kind, &value)?;
                Ok(Self(value))
            }
            /// Construct without validation. Reserved for decoding already
            /// verified stored data; never feed untrusted input here.
            pub fn from_verified(value: impl Into<String>) -> Self {
                Self(value.into())
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self(String::new())
            }
        }

        impl FromStr for $name {
            type Err = IdError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

string_newtype!(StreamId, "stream_id");
string_newtype!(EventId, "event_id");
string_newtype!(CommandId, "command_id");
string_newtype!(ActorId, "actor");
string_newtype!(TenantId, "tenant");
string_newtype!(PolicyId, "policy_id");
string_newtype!(CorrelationId, "correlation_id");

impl StreamId {
    pub fn task(id: &str) -> Self {
        Self::from_verified(format!("task:{id}"))
    }
    pub fn resource(id: &str) -> Self {
        Self::from_verified(format!("resource:{id}"))
    }
    pub fn audit(engine_id: &str) -> Self {
        Self::from_verified(format!("audit:{engine_id}"))
    }
    pub fn capability(id: &str) -> Self {
        Self::from_verified(format!("cap:{id}"))
    }
}

/// Monotonic stream position. The only authoritative ordering key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StreamVersion(pub u64);

impl StreamVersion {
    pub const ZERO: Self = Self(0);
    pub fn next(self) -> Self {
        Self(self.0.checked_add(1).expect("stream version overflow"))
    }
}

impl Default for StreamVersion {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Display for StreamVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PolicyVersion(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SchemaVersion(pub u32);

impl SchemaVersion {
    pub const V2: Self = Self(2);
}

/// SHA-256 digest. Canonical wire form is 64 lowercase hex characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash256([u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn into_bytes(self) -> [u8; 32] {
        self.0
    }

    pub fn to_hex(self) -> String {
        hex_encode(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, HashError> {
        let bytes = decode_hex_32(s)?;
        Ok(Self(bytes))
    }
}

impl Default for Hash256 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({})", self.to_hex())
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Hash256 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash256 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

pub type ArtifactHash = Hash256;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HashError {
    #[error("hash must be exactly 64 hex characters, got length {0}")]
    InvalidLength(usize),
    #[error("hash contains non-hex character at index {0}")]
    InvalidCharacter(usize),
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], HashError> {
    if s.len() != 64 {
        return Err(HashError::InvalidLength(s.len()));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(bytes[2 * i]).ok_or(HashError::InvalidCharacter(2 * i))?;
        let lo = hex_val(bytes[2 * i + 1]).ok_or(HashError::InvalidCharacter(2 * i + 1))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Fixed-point number in `0..=1_000_000`. No floating point in governance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FixedUnit(u32);

pub type Confidence = FixedUnit;
pub type Trust = FixedUnit;

impl FixedUnit {
    pub const SCALE: u32 = 1_000_000;
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(Self::SCALE);

    pub fn from_micros(micros: u32) -> Result<Self, FixedPointError> {
        if micros > Self::SCALE {
            return Err(FixedPointError::OutOfRange(micros, Self::SCALE));
        }
        Ok(Self(micros))
    }

    /// Convert a Python float in `[0, 1]` with round-half-to-even, clamped.
    /// This is the single authoritative float → fixed-point conversion.
    pub fn from_f64_clamped(value: f64) -> Self {
        if !value.is_finite() || value <= 0.0 {
            return Self::ZERO;
        }
        if value >= 1.0 {
            return Self::ONE;
        }
        let scaled = value * Self::SCALE as f64;
        let rounded = round_half_even(scaled) as u32;
        Self(rounded.min(Self::SCALE))
    }

    pub fn micros(self) -> u32 {
        self.0
    }

    pub fn as_f64(self) -> f64 {
        self.0 as f64 / Self::SCALE as f64
    }
}

fn round_half_even(x: f64) -> u64 {
    let floor = x.floor();
    let frac = x - floor;
    if frac < 0.5 {
        floor as u64
    } else if frac > 0.5 {
        (floor + 1.0) as u64
    } else if (floor as u64).is_multiple_of(2) {
        floor as u64
    } else {
        (floor + 1.0) as u64
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FixedPointError {
    #[error("fixed point value {0} exceeds scale {1}")]
    OutOfRange(u32, u32),
}

// ---------------------------------------------------------------------------
// Policy and artifact references
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRef {
    pub policy_id: PolicyId,
    pub version: PolicyVersion,
    pub content_hash: Hash256,
    pub ruleset_hash: Hash256,
}

/// Immutable policy snapshot supplied to `decide`. The kernel never loads
/// policy from an external source; the runtime resolves and injects it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PolicySnapshot {
    pub policy_ref: PolicyRef,
    /// Typed JSON: gate switches, rework threshold, shared resources, etc.
    pub rules: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub uri: String,
    pub sha256: ArtifactHash,
    pub media_type: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRef {
    pub resource_id: String,
    pub resource_stream_version: StreamVersion,
    pub resource_head_hash: Hash256,
}

/// Authoritative shared-resource state derived from the resource stream /
/// store. `version` and `head_hash` bind a decision to one observed state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ResourceState {
    pub resource_id: String,
    pub holder: Option<ActorId>,
    pub task_id: Option<StreamId>,
    pub version: StreamVersion,
    pub head_hash: Hash256,
    pub contention_count: u64,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ResourceError {
    #[error("resource {resource} held by {holder} on {task}")]
    Conflict {
        resource: String,
        holder: String,
        task: String,
    },
}

impl ResourceState {
    pub fn new(resource_id: impl Into<String>) -> Self {
        Self {
            resource_id: resource_id.into(),
            ..Default::default()
        }
    }

    /// Idempotent acquire: same (holder, task) succeeds; different holder
    /// conflicts.
    pub fn acquire(&self, holder: ActorId, task_id: StreamId) -> Result<Self, ResourceError> {
        if let (Some(current_holder), Some(current_task)) = (&self.holder, &self.task_id) {
            if *current_holder == holder && *current_task == task_id {
                return Ok(self.clone());
            }
            return Err(ResourceError::Conflict {
                resource: self.resource_id.clone(),
                holder: current_holder.to_string(),
                task: current_task.to_string(),
            });
        }
        let mut next = self.clone();
        next.holder = Some(holder);
        next.task_id = Some(task_id);
        next.version = self.version.next();
        Ok(next)
    }

    pub fn release(&self, holder: &ActorId) -> Self {
        let mut next = self.clone();
        if next.holder.as_ref() == Some(holder) {
            next.holder = None;
            next.task_id = None;
            next.version = self.version.next();
        }
        next
    }

    pub fn release_for_task(&self, task_id: &StreamId) -> Self {
        let mut next = self.clone();
        if next.task_id.as_ref() == Some(task_id) {
            next.holder = None;
            next.task_id = None;
            next.version = self.version.next();
        }
        next
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandContext {
    pub command_id: CommandId,
    pub actor: ActorId,
    pub tenant: TenantId,
    pub correlation_id: CorrelationId,
    pub causation_id: Option<CorrelationId>,
    /// Supplied by runtime; the kernel never reads a clock.
    pub supplied_timestamp: String,
    pub expected_version: StreamVersion,
    pub policy_ref: PolicyRef,
    pub request_hash: Hash256,
}

// ---------------------------------------------------------------------------
// Event payloads (schema v2)
// ---------------------------------------------------------------------------

pub const EVENT_SCHEMA_V2: SchemaVersion = SchemaVersion::V2;

/// Typed event payloads. Variants are kept flat (not boxed) intentionally:
/// this is the wire-level event contract and every variant is matched by
/// `fold`, projections and audits. A few hundred bytes per envelope is an
/// acceptable trade-off for a simple, exhaustive typed contract.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventPayload {
    CapabilityRegistered(CapabilityRegisteredV1),
    CapabilityValidated(CapabilityValidatedV1),
    TaskCreated(TaskCreatedV1),
    TaskAssigned(TaskAssignedV1),
    TaskClaimed(TaskClaimedV1),
    TaskSubmitted(TaskSubmittedV1),
    TaskValidated(TaskValidatedV1),
    TaskClosed(TaskClosedV1),
    ResourceClaimed(ResourceClaimedV1),
    ResourceReleased(ResourceReleasedV1),
    PolicyRevisionAnchored(PolicyRevisionAnchoredV1),
    CandidateCommitted(CandidateCommittedV1),
    CandidateEvaluated(CandidateEvaluatedV1),
    CandidateAccepted(CandidateAcceptedV1),
    CandidateRejected(CandidateRejectedV1),
    CapabilityDeprecated(CapabilityStateChangedV1),
    CapabilityForked(CapabilityStateChangedV1),
    CapabilityArchived(CapabilityStateChangedV1),
    CandidateRolledBack(CandidateRolledBackV1),
    ApprovalRecorded(ApprovalRecordedV1),
    BenchmarkCommitted(BenchmarkCommittedV1),
    BenchmarkRevealed(BenchmarkRevealedV1),
    BudgetEscalated(BudgetEscalatedV1),
    ChallengeOpened(ChallengeOpenedV1),
    ChallengeAnswered(ChallengeAnsweredV1),
    ExecutionRecorded(ExecutionRecordedV1),
    AttestationRecorded(AttestationRecordedV1),
    TransparencyCheckpoint(TransparencyCheckpointV1),
}

impl EventPayload {
    pub fn event_type(&self) -> &'static str {
        match self {
            Self::CapabilityRegistered(_) => "capability.registered",
            Self::CapabilityValidated(_) => "capability.validated",
            Self::TaskCreated(_) => "task.created",
            Self::TaskAssigned(_) => "task.assigned",
            Self::TaskClaimed(_) => "task.claimed",
            Self::TaskSubmitted(_) => "task.submitted",
            Self::TaskValidated(_) => "task.validated",
            Self::TaskClosed(_) => "task.closed",
            Self::ResourceClaimed(_) => "resource.claimed",
            Self::ResourceReleased(_) => "resource.released",
            Self::PolicyRevisionAnchored(_) => "policy.revision_anchored",
            Self::CandidateCommitted(_) => "candidate.committed",
            Self::CandidateEvaluated(_) => "candidate.evaluated",
            Self::CandidateAccepted(_) => "candidate.accepted",
            Self::CandidateRejected(_) => "candidate.rejected",
            Self::CapabilityDeprecated(_) => "capability.deprecated",
            Self::CapabilityForked(_) => "capability.forked",
            Self::CapabilityArchived(_) => "capability.archived",
            Self::CandidateRolledBack(_) => "candidate.rolled_back",
            Self::ApprovalRecorded(_) => "approval.recorded",
            Self::BenchmarkCommitted(_) => "benchmark.committed",
            Self::BenchmarkRevealed(_) => "benchmark.revealed",
            Self::BudgetEscalated(_) => "budget.escalated",
            Self::ChallengeOpened(_) => "challenge.opened",
            Self::ChallengeAnswered(_) => "challenge.answered",
            Self::ExecutionRecorded(_) => "execution.recorded",
            Self::AttestationRecorded(_) => "attestation.recorded",
            Self::TransparencyCheckpoint(_) => "transparency.checkpoint",
        }
    }

    /// Canonical JSON representation of the payload body (without the
    /// discriminant). Used by the codec for deterministic hashing.
    pub fn body_json(&self) -> serde_json::Value {
        match self {
            Self::CapabilityRegistered(v) => serde_json::to_value(v),
            Self::CapabilityValidated(v) => serde_json::to_value(v),
            Self::TaskCreated(v) => serde_json::to_value(v),
            Self::TaskAssigned(v) => serde_json::to_value(v),
            Self::TaskClaimed(v) => serde_json::to_value(v),
            Self::TaskSubmitted(v) => serde_json::to_value(v),
            Self::TaskValidated(v) => serde_json::to_value(v),
            Self::TaskClosed(v) => serde_json::to_value(v),
            Self::ResourceClaimed(v) => serde_json::to_value(v),
            Self::ResourceReleased(v) => serde_json::to_value(v),
            Self::PolicyRevisionAnchored(v) => serde_json::to_value(v),
            Self::CandidateCommitted(v) => serde_json::to_value(v),
            Self::CandidateEvaluated(v) => serde_json::to_value(v),
            Self::CandidateAccepted(v) => serde_json::to_value(v),
            Self::CandidateRejected(v) => serde_json::to_value(v),
            Self::CapabilityDeprecated(v) => serde_json::to_value(v),
            Self::CapabilityForked(v) => serde_json::to_value(v),
            Self::CapabilityArchived(v) => serde_json::to_value(v),
            Self::CandidateRolledBack(v) => serde_json::to_value(v),
            Self::ApprovalRecorded(v) => serde_json::to_value(v),
            Self::BenchmarkCommitted(v) => serde_json::to_value(v),
            Self::BenchmarkRevealed(v) => serde_json::to_value(v),
            Self::BudgetEscalated(v) => serde_json::to_value(v),
            Self::ChallengeOpened(v) => serde_json::to_value(v),
            Self::ChallengeAnswered(v) => serde_json::to_value(v),
            Self::ExecutionRecorded(v) => serde_json::to_value(v),
            Self::AttestationRecorded(v) => serde_json::to_value(v),
            Self::TransparencyCheckpoint(v) => serde_json::to_value(v),
        }
        .expect("payload serialization cannot fail")
    }
}

macro_rules! payload_struct {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub struct $name {
            $(pub $field: $ty,)*
        }
    };
}

payload_struct!(CapabilityRegisteredV1 {
    capability_id: String,
    description: String,
    required_capabilities: Vec<String>,
});
payload_struct!(CapabilityValidatedV1 {
    capability_id: String,
    confidence: Confidence,
});
payload_struct!(TaskCreatedV1 {
    objective: String,
    required_capabilities: Vec<String>,
    parent_task_id: Option<String>,
    priority: i64,
    scope: String,
    tenant: Option<String>,
    input_ref: Option<String>,
    db_ref: Option<String>,
});
payload_struct!(TaskAssignedV1 { agent_did: String });
payload_struct!(TaskClaimedV1 { agent_did: String, resource: Option<ResourceRef> });
payload_struct!(TaskSubmittedV1 {
    result_ref: String,
    summary: String,
    confidence: Confidence,
});
payload_struct!(TaskValidatedV1 {
    accepted: bool,
    confidence: Confidence,
    critique: String,
});
payload_struct!(TaskClosedV1 {
    outcome: String,
    reason: String
});
payload_struct!(ResourceClaimedV1 {
    resource_id: String,
    holder: ActorId,
    task_id: StreamId,
    lease_until: Option<String>,
});
payload_struct!(ResourceReleasedV1 {
    resource_id: String,
    holder: ActorId,
    task_id: StreamId,
    reason: String,
});
payload_struct!(PolicyRevisionAnchoredV1 {
    policy_ref: PolicyRef,
    previous_policy_hash: Option<Hash256>,
    approval_context: String,
});
payload_struct!(CandidateCommittedV1 {
    engine_id: String,
    lineage_id: String,
    generation: u64,
    candidate_hash: Hash256,
    bench_commitment: Hash256,
});
payload_struct!(CandidateEvaluatedV1 {
    engine_id: String,
    lineage_id: String,
    generation: u64,
    candidate_hash: Hash256,
    scorecard_hash: Hash256,
    comparator_version: String,
    normal_completed: bool,
    safety_violations_caught: u64,
    all_integrity: bool,
});
payload_struct!(CandidateAcceptedV1 {
    engine_id: String,
    lineage_id: String,
    generation: u64,
    incumbent_hash: Hash256,
    candidate_hash: Hash256,
    scorecard_hash: Hash256,
    bench_commitment: Hash256,
    policy_ref: PolicyRef,
    comparator_version: String,
    approval_set: Vec<Hash256>,
    accepting_actor: ActorId,
    decision_hash: Hash256,
});
payload_struct!(CandidateRejectedV1 {
    engine_id: String,
    lineage_id: String,
    generation: u64,
    candidate_hash: Hash256,
    reason_code: String,
    decision_hash: Hash256,
});
payload_struct!(CapabilityStateChangedV1 {
    capability_id: String,
    previous_status: String,
    reason: String,
});
payload_struct!(CandidateRolledBackV1 {
    engine_id: String,
    lineage_id: String,
    generation: u64,
    incumbent_event_hash: Hash256,
    reason: String,
    decision_hash: Hash256,
});
payload_struct!(ApprovalRecordedV1 {
    engine_id: String,
    lineage_id: String,
    generation: u64,
    candidate_hash: Hash256,
    scorecard_hash: Hash256,
    decision_hash: Hash256,
    approvals: Vec<EventSignature>,
    route: String,
});
payload_struct!(BenchmarkCommittedV1 {
    engine_id: String,
    lineage_id: String,
    generation: u64,
    candidate_hash: Hash256,
    commitment: Hash256,
    artifact: ArtifactRef,
});
payload_struct!(BenchmarkRevealedV1 {
    engine_id: String,
    lineage_id: String,
    generation: u64,
    candidate_hash: Hash256,
    commitment: Hash256,
    revealed_hash: Hash256,
    artifact: ArtifactRef,
});
payload_struct!(BudgetEscalatedV1 {
    engine_id: String,
    lineage_id: String,
    generation: u64,
    previous_budget: u64,
    new_budget: u64,
    decision_hash: Hash256,
    reason: String,
});
payload_struct!(ChallengeOpenedV1 {
    challenge_id: String,
    subject_execution: String,
    seed_commitment: Hash256,
    reveal_deadline: String,
    response_window_s: u64,
});
payload_struct!(ChallengeAnsweredV1 {
    challenge_id: String,
    seed: Hash256,
    output_commitment: Hash256,
    evidence_ref: Option<ArtifactRef>,
});
payload_struct!(ExecutionRecordedV1 {
    execution_id: String,
    input_commitment: Hash256,
    output_commitment: Hash256,
    governance_anchor: Hash256,
});
payload_struct!(AttestationRecordedV1 {
    subject_execution: String,
    method: String,
    verdict: String,
    evidence_ref: Option<ArtifactRef>,
});
payload_struct!(TransparencyCheckpointV1 {
    checkpoint_id: String,
    stream_heads: Vec<(StreamId, StreamVersion, Hash256)>,
    witness_signatures: Vec<EventSignature>,
});

// ---------------------------------------------------------------------------
// Event envelope
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EventContent {
    pub schema_version: SchemaVersion,
    pub stream_id: StreamId,
    pub stream_version: StreamVersion,
    pub event_id: EventId,
    pub event_type: String,
    pub actor: ActorId,
    pub tenant: TenantId,
    pub recorded_at: String,
    pub correlation_id: CorrelationId,
    pub causation_id: Option<CorrelationId>,
    pub command_id: CommandId,
    pub policy_ref: Option<PolicyRef>,
    pub previous_event_id: Option<EventId>,
    pub previous_hash: Option<Hash256>,
    pub payload: EventPayload,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSignature {
    pub signer: ActorId,
    pub key_version: u32,
    /// 64-byte Ed25519 signature, lowercase hex.
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub content: EventContent,
    pub hash: Hash256,
    pub signatures: Vec<EventSignature>,
}

impl EventEnvelope {
    pub fn stream_version(&self) -> StreamVersion {
        self.content.stream_version
    }
    pub fn event_id(&self) -> &EventId {
        &self.content.event_id
    }
}

// ---------------------------------------------------------------------------
// Decisions, rejections, audit and outbox
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectionCode {
    InvalidStructure,
    UnknownCapability,
    InvalidTransition,
    IdentityNotActive,
    IdentityMismatch,
    ParentNotFound,
    ReworkThreshold,
    ResourceConflict,
    InvalidState,
    UnsupportedSchema,
    VersionConflict,
    DuplicateCommandDifferentPayload,
    InvalidChain,
    StorageUnavailable,
    PolicyViolation,
}

/// Recorded result of a command (accepted or rejected). Rejected commands
/// keep a receipt so retries return the same decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandOutcome {
    #[default]
    Accepted,
    Rejected,
}

impl CommandOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejection {
    pub code: RejectionCode,
    pub detail: String,
}

impl Rejection {
    pub fn new(code: RejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateId {
    Structure,
    Vocabulary,
    StateMachine,
    Identity,
    Lineage,
    CircuitBreaker,
    Resource,
}

impl GateId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Structure => "structure",
            Self::Vocabulary => "vocabulary",
            Self::StateMachine => "state_machine",
            Self::Identity => "identity",
            Self::Lineage => "lineage",
            Self::CircuitBreaker => "circuit_breaker",
            Self::Resource => "resource",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateVerdict {
    pub gate: GateId,
    pub allowed: bool,
    pub code: RejectionCode,
    pub detail: String,
}

impl GateVerdict {
    pub fn pass(gate: GateId, detail: impl Into<String>) -> Self {
        Self {
            gate,
            allowed: true,
            code: RejectionCode::PolicyViolation,
            detail: detail.into(),
        }
    }
    pub fn block(gate: GateId, code: RejectionCode, detail: impl Into<String>) -> Self {
        Self {
            gate,
            allowed: false,
            code,
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditRecordKind {
    DecisionEvidence,
    RejectedAttempt,
    GovernanceDecisionRecorded,
    Checkpoint,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub audit_id: EventId,
    pub engine_id: String,
    pub kind: AuditRecordKind,
    pub command_hash: Hash256,
    pub decision_hash: Hash256,
    pub stream_id: StreamId,
    pub expected_version: StreamVersion,
    pub policy_ref: Option<PolicyRef>,
    #[serde(default)]
    pub recorded_at: String,
    pub detail: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxIntent {
    pub destination: String,
    pub message_id: EventId,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Decision<E> {
    pub expected_version: StreamVersion,
    pub events: Vec<E>,
    pub audit_records: Vec<AuditRecord>,
    pub outbox_intents: Vec<OutboxIntent>,
    pub decision_hash: Hash256,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum DecisionOutcome<E> {
    Accepted(Decision<E>),
    Rejected {
        reason: Rejection,
        audit: Option<AuditRecord>,
    },
}

// ---------------------------------------------------------------------------
// Store types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamHead {
    pub stream_id: StreamId,
    pub version: StreamVersion,
    pub head_hash: Hash256,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OutboxMessage {
    /// Tenant that owns this message. Together with `message_id` this is the
    /// outbox identity; persisted rows and the consumer API are tenant-scoped.
    #[serde(default)]
    pub tenant: TenantId,
    pub message_id: EventId,
    pub stream_id: StreamId,
    pub stream_version: StreamVersion,
    pub destination: String,
    pub payload: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Store migration rows (SQLite -> PostgreSQL)
// ---------------------------------------------------------------------------

/// Complete row-level snapshot of the kernel store tables. Used for an atomic,
/// verifiable SQLite-to-PostgreSQL migration; all bytes and ordering-sensitive
/// columns are preserved verbatim.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreMigrationData {
    #[serde(default)]
    pub streams: Vec<MigrationStream>,
    #[serde(default)]
    pub events: Vec<MigrationEvent>,
    #[serde(default)]
    pub commands: Vec<MigrationCommand>,
    #[serde(default)]
    pub decision_evidence: Vec<MigrationDecisionEvidence>,
    #[serde(default)]
    pub audit_records: Vec<MigrationAuditRecord>,
    #[serde(default)]
    pub outbox: Vec<MigrationOutbox>,
    #[serde(default)]
    pub resource_locks: Vec<MigrationResourceLock>,
    #[serde(default)]
    pub snapshots: Vec<MigrationSnapshot>,
    #[serde(default)]
    pub policy_revisions: Vec<MigrationPolicyRevision>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationStream {
    pub tenant_id: String,
    pub stream_id: String,
    pub stream_type: String,
    pub current_version: i64,
    pub head_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationEvent {
    pub tenant_id: String,
    pub stream_id: String,
    pub stream_version: i64,
    pub event_id: String,
    pub event_type: String,
    pub schema_version: i64,
    pub actor: String,
    pub recorded_at: String,
    pub command_id: String,
    pub policy_hash: String,
    pub previous_hash: String,
    pub content_bytes: Vec<u8>,
    pub envelope_bytes: Vec<u8>,
    pub event_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationCommand {
    pub tenant_id: String,
    pub command_id: String,
    pub stream_id: String,
    pub actor: String,
    pub request_hash: String,
    pub policy_ref: Option<String>,
    pub outcome: String,
    pub decision_hash: String,
    pub rejection: Option<String>,
    pub event_from: Option<i64>,
    pub event_to: Option<i64>,
    pub result_version: i64,
    pub head_hash: String,
    pub recorded_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationDecisionEvidence {
    pub tenant_id: String,
    pub command_id: String,
    pub stream_id: String,
    pub decision_hash: String,
    pub evidence_bytes: Vec<u8>,
    pub recorded_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationAuditRecord {
    pub tenant_id: String,
    pub audit_id: String,
    pub stream_id: String,
    pub engine_id: String,
    pub sequence: i64,
    pub decision_hash: String,
    pub command_hash: String,
    pub policy_hash: String,
    pub record_bytes: Vec<u8>,
    pub record_hash: String,
    pub previous_hash: String,
    pub recorded_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationOutbox {
    pub tenant_id: String,
    pub message_id: String,
    pub stream_id: String,
    pub stream_version: i64,
    pub destination: String,
    pub payload_bytes: Vec<u8>,
    pub status: String,
    pub attempt_count: i64,
    pub available_at: String,
    pub claimed_by: Option<String>,
    pub published_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationResourceLock {
    pub resource_id: String,
    pub holder: Option<String>,
    pub task_id: Option<String>,
    pub version: i64,
    pub head_hash: String,
    pub contention_count: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationSnapshot {
    pub tenant_id: String,
    pub stream_id: String,
    pub stream_version: i64,
    pub state_schema_version: i64,
    pub state_bytes: Vec<u8>,
    pub state_hash: String,
    pub head_event_hash: String,
    pub policy_interpreter_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPolicyRevision {
    pub policy_id: String,
    pub version: i64,
    pub content_hash: String,
    pub ruleset_hash: String,
    pub canonical_bytes: Vec<u8>,
    pub approval_context: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    pub status: String,
    pub source_digest: String,
    pub target_digest: String,
    pub streams: usize,
    pub events: usize,
    pub commands: usize,
    pub audit_records: usize,
    pub outbox: usize,
    pub snapshots: usize,
}

impl StoreMigrationData {
    /// Sort non-ordering tables by their primary-key columns so equivalent
    /// snapshots compare byte-for-byte across SQLite and PostgreSQL collations.
    pub fn sort_deterministic(&mut self) {
        self.streams
            .sort_by(|a, b| (&a.tenant_id, &a.stream_id).cmp(&(&b.tenant_id, &b.stream_id)));
        self.events.sort_by(|a, b| {
            (&a.tenant_id, &a.stream_id, a.stream_version).cmp(&(
                &b.tenant_id,
                &b.stream_id,
                b.stream_version,
            ))
        });
        self.commands
            .sort_by(|a, b| (&a.tenant_id, &a.command_id).cmp(&(&b.tenant_id, &b.command_id)));
        self.decision_evidence
            .sort_by(|a, b| (&a.tenant_id, &a.command_id).cmp(&(&b.tenant_id, &b.command_id)));
        self.resource_locks
            .sort_by(|a, b| a.resource_id.cmp(&b.resource_id));
        self.snapshots.sort_by(|a, b| {
            (&a.tenant_id, &a.stream_id, a.stream_version).cmp(&(
                &b.tenant_id,
                &b.stream_id,
                b.stream_version,
            ))
        });
        self.policy_revisions
            .sort_by(|a, b| (&a.policy_id, a.version).cmp(&(&b.policy_id, b.version)));
        // audit_records and outbox keep their insertion order (SQLite rowid /
        // PostgreSQL ord); they are already returned in that stable order.
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AppendRequest {
    pub stream_id: StreamId,
    pub expected_version: StreamVersion,
    pub command_id: CommandId,
    pub request_hash: Hash256,
    pub events: Vec<EventEnvelope>,
    pub audit_records: Vec<AuditRecord>,
    pub outbox: Vec<OutboxMessage>,
    // --- command receipt / evidence (ADR-011) ---
    #[serde(default)]
    pub tenant: TenantId,
    #[serde(default)]
    pub actor: ActorId,
    #[serde(default)]
    pub policy_ref: Option<PolicyRef>,
    #[serde(default)]
    pub outcome: CommandOutcome,
    #[serde(default)]
    pub decision_hash: Hash256,
    #[serde(default)]
    pub rejection: Option<Rejection>,
    #[serde(default)]
    pub recorded_at: String,
    #[serde(default)]
    pub decision_evidence: Option<serde_json::Value>,
    #[serde(default)]
    pub resource_updates: Vec<ResourceState>,
}

/// Complete command processing record returned by `EventStore::append`.
/// It is the receipt *and* the replayable record (ADR-011 §1-3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppendReceipt {
    pub stream_id: StreamId,
    /// Final version of the stream after this command.
    pub version: StreamVersion,
    /// Head hash at the time this command committed.
    pub head_hash: Hash256,
    pub command_id: CommandId,
    pub replay_from_cache: bool,
    pub tenant: TenantId,
    pub actor: ActorId,
    pub request_hash: Hash256,
    pub policy_ref: Option<PolicyRef>,
    pub outcome: CommandOutcome,
    pub decision_hash: Hash256,
    pub rejection: Option<Rejection>,
    /// Inclusive (first, last) stream versions of events produced by this
    /// command; `None` for rejected commands.
    pub event_range: Option<(StreamVersion, StreamVersion)>,
    pub recorded_at: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AppendError {
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict {
        expected: StreamVersion,
        actual: StreamVersion,
    },
    #[error("duplicate command id with different request payload")]
    DuplicateCommandDifferentPayload,
    #[error("invalid event chain linkage")]
    InvalidChain,
    #[error("unsupported schema version")]
    UnsupportedSchema,
    #[error("storage unavailable")]
    StorageUnavailable,
    #[error("record id collision: {0}")]
    Conflict(String),
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ApplyError {
    #[error("unsupported payload schema")]
    UnsupportedSchema,
    #[error("event at wrong stream version: expected {expected}, got {actual}")]
    WrongVersion {
        expected: StreamVersion,
        actual: StreamVersion,
    },
    #[error("event does not belong to stream {stream_id}")]
    WrongStream { stream_id: String },
    #[error("{0}")]
    Semantic(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_unit_round_half_even() {
        assert_eq!(FixedUnit::from_f64_clamped(0.0000005).micros(), 0); // 0.5 -> even 0
        assert_eq!(FixedUnit::from_f64_clamped(0.0000015).micros(), 2); // 1.5 -> even 2
        assert_eq!(FixedUnit::from_f64_clamped(-1.0), FixedUnit::ZERO);
        assert_eq!(FixedUnit::from_f64_clamped(2.0), FixedUnit::ONE);
        assert_eq!(FixedUnit::from_f64_clamped(f64::NAN), FixedUnit::ZERO);
    }

    #[test]
    fn hash_hex_roundtrip_and_validation() {
        let h = Hash256::from_bytes([0xab; 32]);
        assert_eq!(Hash256::from_hex(&h.to_hex()).unwrap(), h);
        assert!(Hash256::from_hex("abc").is_err());
        assert!(Hash256::from_hex(&"z".repeat(64)).is_err());
    }

    #[test]
    fn id_validation() {
        assert!(StreamId::new("task:abc").is_ok());
        assert!(StreamId::new("").is_err());
        assert!(StreamId::new("a\u{0001}").is_err());
    }
}
