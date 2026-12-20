#![forbid(unsafe_code)]
//! Task governance: state machine, seven deterministic gates, resource
//! streams, count_rework_loops, and versioned anchor specs.

use agentrsi_crypto::sha256;
use agentrsi_engine::{finalize_decision, rejection_decision_hash, Aggregate};
use agentrsi_types::{
    ActorId, ApplyError, AuditRecord, AuditRecordKind, CommandContext, Confidence, Decision,
    DecisionOutcome, EventId, EventPayload, GateId, GateVerdict, Hash256, OutboxIntent, PolicyRef,
    PolicySnapshot, Rejection, RejectionCode, ResourceRef, StreamId, StreamVersion, TaskAssignedV1,
    TaskClaimedV1, TaskClosedV1, TaskCreatedV1, TaskSubmittedV1, TaskValidatedV1,
};
pub use agentrsi_types::{ResourceError, ResourceState};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod crdt;
pub use crdt::{merge_event_refs, ChainEventRef, CrdtState, StatusOrder};

// ---------------------------------------------------------------------------
// Task status and transition table (must match Python _TASK_TRANSITIONS)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    #[default]
    Open,
    Assigned,
    InProgress,
    Submitted,
    Validated,
    Rejected,
    Closed,
}

impl TaskStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Assigned => "assigned",
            Self::InProgress => "in_progress",
            Self::Submitted => "submitted",
            Self::Validated => "validated",
            Self::Rejected => "rejected",
            Self::Closed => "closed",
        }
    }

    pub fn can_transition_to(self, target: TaskStatus) -> bool {
        matches!(
            (self, target),
            (Self::Open, Self::Assigned | Self::InProgress | Self::Closed)
                | (Self::Assigned, Self::InProgress)
                | (Self::InProgress, Self::InProgress | Self::Submitted)
                | (Self::Submitted, Self::Validated | Self::Rejected)
                | (Self::Rejected, Self::InProgress | Self::Closed)
                | (Self::Validated, Self::Closed)
        )
    }
}

/// Determine the status a payload implies, mirroring Python `_event_to_status`.
pub fn event_to_status(payload: &EventPayload) -> Option<TaskStatus> {
    match payload {
        EventPayload::TaskCreated(_) => Some(TaskStatus::Open),
        EventPayload::TaskAssigned(_) => Some(TaskStatus::Assigned),
        EventPayload::TaskClaimed(_) => Some(TaskStatus::InProgress),
        EventPayload::TaskSubmitted(_) => Some(TaskStatus::Submitted),
        EventPayload::TaskValidated(v) => Some(if v.accepted {
            TaskStatus::Validated
        } else {
            TaskStatus::Rejected
        }),
        EventPayload::TaskClosed(_) => Some(TaskStatus::Closed),
        _ => None,
    }
}

/// Outcome-specific closing table (ADR-011 §5). Shared by decide and is
/// re-implemented independently by fold / projection / auditor tests.
pub fn close_outcome_allowed(status: TaskStatus, outcome: &str) -> bool {
    match outcome {
        "accepted" | "completed" => status == TaskStatus::Validated,
        "rejected" => status == TaskStatus::Rejected,
        "cancelled" => status != TaskStatus::Closed,
        _ => false,
    }
}

/// Fold task status across events; the last status-bearing event wins.
pub fn derive_task_status<'a>(events: impl IntoIterator<Item = &'a EventPayload>) -> TaskStatus {
    let mut status = TaskStatus::Open;
    for payload in events {
        if let Some(s) = event_to_status(payload) {
            status = s;
        }
    }
    status
}

/// Count REJECTED → re-claim cycles. This is the exact Python fold: only
/// TASK_CREATE / TASK_CLAIM / TASK_VALIDATE affect the tracked status.
pub fn count_rework_loops<'a>(events: impl IntoIterator<Item = &'a EventPayload>) -> usize {
    let mut status = TaskStatus::Open;
    let mut loops = 0usize;
    for payload in events {
        let next = match payload {
            EventPayload::TaskCreated(_) => Some(TaskStatus::Open),
            EventPayload::TaskClaimed(_) => Some(TaskStatus::InProgress),
            EventPayload::TaskValidated(v) => Some(if v.accepted {
                TaskStatus::Validated
            } else {
                TaskStatus::Rejected
            }),
            _ => None,
        };
        if let Some(s) = next {
            if s == TaskStatus::InProgress && status == TaskStatus::Rejected {
                loops += 1;
            }
            status = s;
        }
    }
    loops
}

/// Agent bound by the latest claim; a rejection releases the binding.
pub fn current_claim_holder<'a>(
    events: impl IntoIterator<Item = &'a EventPayload>,
) -> Option<String> {
    let mut holder = None;
    for payload in events {
        match payload {
            EventPayload::TaskClaimed(v) => holder = Some(v.agent_did.clone()),
            EventPayload::TaskValidated(v) if !v.accepted => holder = None,
            _ => {}
        }
    }
    holder
}

// ---------------------------------------------------------------------------
// AnchorSpec
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorSpec {
    pub anchor_id: String,
    pub version: u64,
    pub created_at: String,
    pub enforce_identity: bool,
    pub enforce_lineage: bool,
    pub enforce_circuit_breaker: bool,
    pub cascade_cancel: bool,
    pub validator_not_submitter: bool,
    pub rework_threshold: u32,
    pub shared_resources: Vec<String>,
    pub required_payload_fields: std::collections::BTreeMap<String, Vec<String>>,
}

impl Default for AnchorSpec {
    fn default() -> Self {
        let mut required = std::collections::BTreeMap::new();
        required.insert("task_submit".into(), vec!["result_ref".into()]);
        required.insert("task_validate".into(), vec!["accepted".into()]);
        Self {
            anchor_id: "adl-task-governance".into(),
            version: 1,
            created_at: "1970-01-01T00:00:00Z".into(),
            enforce_identity: true,
            enforce_lineage: true,
            enforce_circuit_breaker: true,
            cascade_cancel: true,
            validator_not_submitter: true,
            rework_threshold: 20,
            shared_resources: vec![],
            required_payload_fields: required,
        }
    }
}

impl AnchorSpec {
    /// Python `canonical_hash(content_dict())`: sha256 of compact-ish
    /// `json.dumps(sort_keys=True, default=str)` bytes.
    pub fn anchor_hash(&self) -> Hash256 {
        let value = serde_json::to_value(self).expect("anchor serializable");
        let bytes = agentrsi_codec::CanonicalV1Legacy::json_bytes(&value);
        sha256(&bytes)
    }

    pub fn to_policy_snapshot(&self, policy_ref: PolicyRef) -> PolicySnapshot {
        PolicySnapshot {
            policy_ref,
            rules: serde_json::to_value(self).expect("anchor serializable"),
        }
    }
}

// ---------------------------------------------------------------------------
// Gate context and fixed-order evaluation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct HandoffContext<'a> {
    pub task_id: StreamId,
    pub event_type: &'static str,
    pub actor: ActorId,
    pub payload: &'a EventPayload,
    pub current_status: TaskStatus,
    /// Current authoritative stream version (0 = empty stream). Used to
    /// enforce genesis-only Create.
    pub current_version: StreamVersion,
    pub prior_events: Vec<EventPayload>,
    /// Prior completed rework loops (Rejected -> InProgress). When supplied,
    /// this is authoritative and `prior_events` is not scanned. `TaskState`
    /// carries the folded count, so `decide` never needs the full history.
    pub holder: Option<String>,
    pub prior_rework_loops: Option<usize>,
    /// External registries. `None` means "no evidence supplied" and gates
    /// fail closed when the command actually needs that evidence.
    pub known_capabilities: Option<Vec<String>>,
    pub known_parents: Option<Vec<StreamId>>,
    pub active_actors: Option<Vec<ActorId>>,
    pub resource_state: Option<ResourceState>,
}

/// Injected external decision context (ADR-011 §6). Absence is explicit.
#[derive(Clone, Debug, Default)]
pub struct GateEnv {
    pub known_capabilities: Option<Vec<String>>,
    pub known_parents: Option<Vec<StreamId>>,
    pub active_actors: Option<Vec<ActorId>>,
    pub resource_state: Option<ResourceState>,
}

/// Version of the external decision-context snapshot wire format.
pub const DECISION_CONTEXT_SCHEMA_VERSION: u32 = 1;

fn deserialize_optional_parents<'de, D>(deserializer: D) -> Result<Option<Vec<StreamId>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<Vec<String>>::deserialize(deserializer)?;
    Ok(raw.map(|parents| {
        parents
            .into_iter()
            .map(|p| {
                if p.contains(':') {
                    StreamId::from_verified(p)
                } else {
                    StreamId::task(&p)
                }
            })
            .collect()
    }))
}

/// Immutable external gate context supplied to the authoritative decision.
/// The binding validates `schema_version` and that `policy_revision` matches
/// the command context and policy snapshot; it never accepts an `allowed`
/// boolean or other precomputed verdict (ADR-011 §6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecisionContextSnapshot {
    pub schema_version: u32,
    #[serde(alias = "policy_ref", alias = "policyRef")]
    pub policy_revision: PolicyRef,
    #[serde(default, alias = "capabilities")]
    pub known_capabilities: Option<Vec<String>>,
    #[serde(
        default,
        alias = "known_parent_ids",
        alias = "parents",
        deserialize_with = "deserialize_optional_parents"
    )]
    pub known_parents: Option<Vec<StreamId>>,
    #[serde(default, alias = "actors")]
    pub active_actors: Option<Vec<ActorId>>,
    #[serde(default)]
    pub resource_state: Option<ResourceState>,
    #[serde(default)]
    pub resource_states: Vec<ResourceState>,
}

impl DecisionContextSnapshot {
    pub fn empty(policy_revision: PolicyRef) -> Self {
        Self {
            schema_version: DECISION_CONTEXT_SCHEMA_VERSION,
            policy_revision,
            known_capabilities: None,
            known_parents: None,
            active_actors: None,
            resource_state: None,
            resource_states: Vec::new(),
        }
    }

    /// Validate structural invariants that do not depend on the store.
    pub fn validate_for(
        &self,
        context: &CommandContext,
        policy: &PolicySnapshot,
    ) -> Result<(), String> {
        if self.schema_version != DECISION_CONTEXT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported decision context schema_version {} (expected {})",
                self.schema_version, DECISION_CONTEXT_SCHEMA_VERSION
            ));
        }
        if self.policy_revision != context.policy_ref {
            return Err(
                "decision context policy_revision does not match context.policy_ref".into(),
            );
        }
        if self.policy_revision != policy.policy_ref {
            return Err("decision context policy_revision does not match policy snapshot".into());
        }
        Ok(())
    }

    /// All resource states carried by the snapshot (singular + list).
    pub fn resources(&self) -> Vec<ResourceState> {
        let mut out = Vec::new();
        if let Some(state) = &self.resource_state {
            out.push(state.clone());
        }
        for state in &self.resource_states {
            if !out.iter().any(|s| s.resource_id == state.resource_id) {
                out.push(state.clone());
            }
        }
        out
    }

    /// Build the gate environment selecting the evidence for `resource_id`.
    /// A snapshot for a different resource is never substituted.
    pub fn gate_env_for(&self, resource_id: Option<&str>) -> GateEnv {
        let resources = self.resources();
        let resource_state = match resource_id {
            Some(id) => resources.into_iter().find(|s| s.resource_id == id),
            None => resources.into_iter().next(),
        };
        GateEnv {
            known_capabilities: self.known_capabilities.clone(),
            known_parents: self.known_parents.clone(),
            active_actors: self.active_actors.clone(),
            resource_state,
        }
    }
}

pub struct GateKeeper<'a> {
    pub anchor: &'a AnchorSpec,
}

impl<'a> GateKeeper<'a> {
    pub fn new(anchor: &'a AnchorSpec) -> Self {
        Self { anchor }
    }

    /// Fixed order: structure → vocabulary → state_machine → identity →
    /// lineage → circuit_breaker → resource. First block wins.
    pub fn validate(&self, ctx: &HandoffContext<'_>) -> GateVerdict {
        let gates = [
            GateId::Structure,
            GateId::Vocabulary,
            GateId::StateMachine,
            GateId::Identity,
            GateId::Lineage,
            GateId::CircuitBreaker,
            GateId::Resource,
        ];
        for gate in gates {
            let verdict = match gate {
                GateId::Structure => self.structure(ctx),
                GateId::Vocabulary => self.vocabulary(ctx),
                GateId::StateMachine => self.state_machine(ctx),
                GateId::Identity => self.identity(ctx),
                GateId::Lineage => self.lineage(ctx),
                GateId::CircuitBreaker => self.circuit_breaker(ctx),
                GateId::Resource => self.resource(ctx),
            };
            if !verdict.allowed {
                return verdict;
            }
        }
        GateVerdict::pass(GateId::Structure, "all gates passed")
    }

    fn structure(&self, ctx: &HandoffContext<'_>) -> GateVerdict {
        // Map Rust dotted event type back to the Python AnchorSpec key so
        // required-field checks agree with the Python gate (differential
        // corpus golden/decisions.json).
        let event_key = match ctx.event_type {
            "task.created" => "task_create",
            "task.assigned" => "task_assign",
            "task.claimed" => "task_claim",
            "task.submitted" => "task_submit",
            "task.validated" => "task_validate",
            "task.closed" => "task_close",
            other => other,
        };
        let required = self.anchor.required_payload_fields.get(event_key);
        let missing = required
            .map(|fields| {
                fields
                    .iter()
                    .filter(|f| payload_field_missing(ctx.payload, f))
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if !missing.is_empty() {
            GateVerdict::block(
                GateId::Structure,
                RejectionCode::InvalidStructure,
                format!("missing payload fields: {missing:?}"),
            )
        } else {
            GateVerdict::pass(GateId::Structure, "payload complete")
        }
    }

    fn vocabulary(&self, ctx: &HandoffContext<'_>) -> GateVerdict {
        let caps = match ctx.payload {
            EventPayload::TaskCreated(v) => v.required_capabilities.as_slice(),
            _ => &[],
        };
        if caps.is_empty() {
            return GateVerdict::pass(GateId::Vocabulary, "no capability requirement");
        }
        let Some(known) = &ctx.known_capabilities else {
            return GateVerdict::block(
                GateId::Vocabulary,
                RejectionCode::UnknownCapability,
                "capability registry unavailable: refusing unverified required_capabilities",
            );
        };
        let unknown = caps
            .iter()
            .filter(|c| !known.contains(c))
            .cloned()
            .collect::<Vec<_>>();
        if unknown.is_empty() {
            GateVerdict::pass(GateId::Vocabulary, "vocabulary OK")
        } else {
            GateVerdict::block(
                GateId::Vocabulary,
                RejectionCode::UnknownCapability,
                format!("unknown capabilities: {unknown:?}"),
            )
        }
    }

    fn state_machine(&self, ctx: &HandoffContext<'_>) -> GateVerdict {
        let target = match ctx.payload {
            EventPayload::TaskCreated(_) => {
                if ctx.current_version == StreamVersion::ZERO
                    && ctx.current_status == TaskStatus::Open
                {
                    return GateVerdict::pass(GateId::StateMachine, "genesis");
                }
                return GateVerdict::block(
                    GateId::StateMachine,
                    RejectionCode::InvalidTransition,
                    "task already exists: TaskCreated is genesis-only (stream version 1)",
                );
            }
            EventPayload::TaskAssigned(_) => TaskStatus::Assigned,
            EventPayload::TaskClaimed(_) => TaskStatus::InProgress,
            EventPayload::TaskSubmitted(_) => TaskStatus::Submitted,
            EventPayload::TaskValidated(v) => {
                if v.accepted {
                    TaskStatus::Validated
                } else {
                    TaskStatus::Rejected
                }
            }
            EventPayload::TaskClosed(v) => {
                return if close_outcome_allowed(ctx.current_status, &v.outcome) {
                    GateVerdict::pass(GateId::StateMachine, "transition permitted")
                } else {
                    GateVerdict::block(
                        GateId::StateMachine,
                        RejectionCode::InvalidTransition,
                        format!(
                            "{} -> closed ({}) not permitted",
                            ctx.current_status.as_str(),
                            v.outcome
                        ),
                    )
                };
            }
            _ => return GateVerdict::pass(GateId::StateMachine, "no state change"),
        };
        if ctx.current_status.can_transition_to(target) {
            GateVerdict::pass(GateId::StateMachine, "transition permitted")
        } else {
            GateVerdict::block(
                GateId::StateMachine,
                RejectionCode::InvalidTransition,
                format!("{} -> {}", ctx.current_status.as_str(), target.as_str()),
            )
        }
    }

    fn identity(&self, ctx: &HandoffContext<'_>) -> GateVerdict {
        // Python GovernedTaskRegistry prechecks: submit must come from the
        // current claim holder, and a validator must not be that holder.
        if matches!(ctx.payload, EventPayload::TaskSubmitted(_)) {
            if let Some(holder) = &ctx.holder {
                if holder != ctx.actor.as_str() {
                    return GateVerdict::block(
                        GateId::Identity,
                        RejectionCode::IdentityMismatch,
                        format!("submit by non-holder: bound to {holder}"),
                    );
                }
            }
        }
        if self.anchor.validator_not_submitter
            && matches!(ctx.payload, EventPayload::TaskValidated(_))
        {
            if let Some(holder) = &ctx.holder {
                if holder == ctx.actor.as_str() {
                    return GateVerdict::block(
                        GateId::Identity,
                        RejectionCode::IdentityMismatch,
                        "validator must not be the submitting agent (B3 analog)",
                    );
                }
            }
        }
        if !self.anchor.enforce_identity {
            return GateVerdict::pass(GateId::Identity, "identity gate disabled");
        }
        if !is_did(&ctx.actor) {
            // System roles authenticate at the API layer, not the agent registry.
            return GateVerdict::pass(GateId::Identity, "system role");
        }
        let Some(active) = &ctx.active_actors else {
            return GateVerdict::block(
                GateId::Identity,
                RejectionCode::IdentityNotActive,
                format!("identity registry unavailable for actor {}", ctx.actor),
            );
        };
        if !active.contains(&ctx.actor) {
            return GateVerdict::block(
                GateId::Identity,
                RejectionCode::IdentityNotActive,
                format!("actor {} is not ACTIVE", ctx.actor),
            );
        }
        GateVerdict::pass(GateId::Identity, "actor OK")
    }

    fn lineage(&self, ctx: &HandoffContext<'_>) -> GateVerdict {
        if !self.anchor.enforce_lineage {
            return GateVerdict::pass(GateId::Lineage, "lineage gate disabled");
        }
        let parent = match ctx.payload {
            EventPayload::TaskCreated(v) => v.parent_task_id.as_ref(),
            _ => None,
        };
        match parent {
            None => GateVerdict::pass(GateId::Lineage, "no parent"),
            Some(p) => {
                // Python task ids already carry their stream prefix
                // (`task:<id>`); accept both bare ids and full stream ids.
                let stream = if p.starts_with("task:") {
                    StreamId::from_verified(p.clone())
                } else {
                    StreamId::task(p)
                };
                match &ctx.known_parents {
                    None => GateVerdict::block(
                        GateId::Lineage,
                        RejectionCode::ParentNotFound,
                        format!("lineage registry unavailable for parent_task_id {p}"),
                    ),
                    Some(parents) if parents.contains(&stream) => {
                        GateVerdict::pass(GateId::Lineage, "parent verified")
                    }
                    Some(_) => GateVerdict::block(
                        GateId::Lineage,
                        RejectionCode::ParentNotFound,
                        format!("parent_task_id {p} does not exist"),
                    ),
                }
            }
        }
    }

    fn circuit_breaker(&self, ctx: &HandoffContext<'_>) -> GateVerdict {
        if !self.anchor.enforce_circuit_breaker {
            return GateVerdict::pass(GateId::CircuitBreaker, "circuit breaker disabled");
        }
        let rejected = matches!(ctx.payload, EventPayload::TaskValidated(v) if !v.accepted);
        if !rejected {
            return GateVerdict::pass(GateId::CircuitBreaker, "reject-only gate");
        }
        // Python oracle (`GateKeeper.g7_circuit_breaker`): a prospective
        // rejection is refused when `prior_loops + 1 >= threshold`.
        let prior = ctx
            .prior_rework_loops
            .unwrap_or_else(|| count_rework_loops(ctx.prior_events.iter()));
        let loops = prior + 1;
        if loops >= self.anchor.rework_threshold as usize {
            GateVerdict::block(
                GateId::CircuitBreaker,
                RejectionCode::ReworkThreshold,
                format!(
                    "rework loop {loops} would reach threshold {}: reject refused, escalate via close",
                    self.anchor.rework_threshold
                ),
            )
        } else {
            GateVerdict::pass(
                GateId::CircuitBreaker,
                format!("loop {loops} < threshold {}", self.anchor.rework_threshold),
            )
        }
    }

    fn resource(&self, ctx: &HandoffContext<'_>) -> GateVerdict {
        let db_ref = match ctx.payload {
            EventPayload::TaskCreated(v) => v.db_ref.as_ref(),
            EventPayload::TaskClaimed(v) => v.resource.as_ref().map(|r| &r.resource_id),
            _ => None,
        };
        if !matches!(ctx.payload, EventPayload::TaskClaimed(_)) {
            return GateVerdict::pass(GateId::Resource, "claim-only gate");
        }
        let Some(resource_id) = db_ref else {
            return GateVerdict::pass(GateId::Resource, "exclusive object: lock-free");
        };
        if !self
            .anchor
            .shared_resources
            .iter()
            .any(|r| r == resource_id)
        {
            return GateVerdict::pass(GateId::Resource, "exclusive object: lock-free");
        }
        let claim_ref = match ctx.payload {
            EventPayload::TaskClaimed(v) => v.resource.as_ref(),
            _ => None,
        };
        match &ctx.resource_state {
            None => GateVerdict::block(
                GateId::Resource,
                RejectionCode::ResourceConflict,
                format!("shared resource {resource_id} evidence unavailable"),
            ),
            Some(state) if state.resource_id != *resource_id => GateVerdict::block(
                GateId::Resource,
                RejectionCode::ResourceConflict,
                format!(
                    "resource evidence is for {} not {resource_id}",
                    state.resource_id
                ),
            ),
            Some(state)
                if claim_ref.is_some_and(|r| {
                    r.resource_stream_version != state.version
                        || r.resource_head_hash != state.head_hash
                }) =>
            {
                GateVerdict::block(
                    GateId::Resource,
                    RejectionCode::ResourceConflict,
                    format!(
                        "stale resource reference for {resource_id}: expected v{}/{}",
                        state.version, state.head_hash
                    ),
                )
            }
            Some(state) => match state.acquire(ctx.actor.clone(), ctx.task_id.clone()) {
                Ok(_) => GateVerdict::pass(GateId::Resource, "shared object lock granted"),
                Err(e) => GateVerdict::block(
                    GateId::Resource,
                    RejectionCode::ResourceConflict,
                    e.to_string(),
                ),
            },
        }
    }
}

fn payload_field_missing(payload: &EventPayload, field: &str) -> bool {
    let value = serde_json::to_value(payload).expect("payload serializable");
    match value.get(field) {
        None => true,
        Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

fn is_did(actor: &ActorId) -> bool {
    actor.as_str().starts_with("did:")
}

// ---------------------------------------------------------------------------
// TaskState + Aggregate implementation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TaskState {
    pub stream_id: StreamId,
    pub status: TaskStatus,
    pub version: StreamVersion,
    pub head_hash: Hash256,
    pub rework_loops: usize,
    pub holder: Option<String>,
    pub result_ref: Option<String>,
    pub validators: Vec<ActorId>,
    pub objective: String,
    pub required_capabilities: Vec<String>,
    pub parent_task_id: Option<String>,
    pub priority: i64,
    pub scope: String,
    pub tenant: Option<String>,
    pub input_ref: Option<String>,
    pub db_ref: Option<String>,
    pub closed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TaskCommand {
    Create {
        objective: String,
        required_capabilities: Vec<String>,
        parent_task_id: Option<String>,
        priority: i64,
        scope: String,
        tenant: Option<String>,
        input_ref: Option<String>,
        db_ref: Option<String>,
    },
    Assign {
        agent_did: String,
    },
    Claim {
        agent_did: String,
        resource: Option<ResourceRef>,
    },
    Submit {
        result_ref: String,
        summary: String,
        confidence: Confidence,
    },
    Validate {
        accepted: bool,
        confidence: Confidence,
        critique: String,
    },
    Close {
        outcome: String,
        reason: String,
    },
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TaskApplyError {
    #[error("task stream mismatch")]
    WrongStream,
    #[error("invalid transition {from} -> {to}")]
    InvalidTransition { from: String, to: String },
    #[error("{0}")]
    Semantic(String),
}

impl TaskState {
    /// Authoritative decide with an injected external context snapshot.
    /// `Aggregate::decide` uses an empty `GateEnv` (fail-closed for gates
    /// that actually need missing evidence).
    pub fn decide_with_env(
        &self,
        command: TaskCommand,
        context: &CommandContext,
        policy: &PolicySnapshot,
        env: &GateEnv,
    ) -> DecisionOutcome<EventPayload> {
        let anchor: AnchorSpec = match serde_json::from_value(policy.rules.clone()) {
            Ok(a) => a,
            Err(e) => {
                return DecisionOutcome::Rejected {
                    reason: Rejection::new(RejectionCode::PolicyViolation, e.to_string()),
                    audit: None,
                }
            }
        };
        let payload = command_to_payload(command, context);
        let ctx = HandoffContext {
            task_id: self.stream_id.clone(),
            event_type: payload.event_type(),
            actor: context.actor.clone(),
            payload: &payload,
            current_status: self.status,
            current_version: self.version,
            prior_events: vec![],
            holder: self.holder.clone(),
            prior_rework_loops: Some(self.rework_loops),
            known_capabilities: env.known_capabilities.clone(),
            known_parents: env.known_parents.clone(),
            active_actors: env.active_actors.clone(),
            resource_state: env.resource_state.clone(),
        };
        let verdict = GateKeeper::new(&anchor).validate(&ctx);
        if !verdict.allowed {
            let code_label = format!("{:?}", verdict.code);
            let detail_label = verdict.detail.clone();
            let reason = Rejection::new(verdict.code, verdict.detail);
            let decision_hash = match rejection_decision_hash(
                &self.stream_id,
                context,
                &policy.policy_ref,
                &reason,
            ) {
                Ok(hash) => hash,
                Err(e) => {
                    // Never degrade to a zero commitment; the runtime's
                    // commit path recomputes and rejects persistable errors.
                    let mut input = Vec::from(b"AgentRSI/rejection-hash-error/v1\0".as_slice());
                    input.extend_from_slice(e.to_string().as_bytes());
                    sha256(&input)
                }
            };
            let audit = AuditRecord {
                audit_id: EventId::from_verified(format!(
                    "audit-{}-{}",
                    context.tenant, context.command_id
                )),
                engine_id: "governance".into(),
                kind: AuditRecordKind::RejectedAttempt,
                command_hash: context.request_hash,
                decision_hash,
                stream_id: self.stream_id.clone(),
                expected_version: context.expected_version,
                policy_ref: Some(policy.policy_ref.clone()),
                recorded_at: context.supplied_timestamp.clone(),
                detail: serde_json::json!({
                    "gate": verdict.gate.as_str(),
                    "code": code_label,
                    "detail": detail_label,
                }),
            };
            return DecisionOutcome::Rejected {
                reason,
                audit: Some(audit),
            };
        }
        let decision = Decision {
            expected_version: context.expected_version,
            events: vec![payload],
            audit_records: vec![],
            outbox_intents: vec![OutboxIntent {
                destination: "governance.decisions".into(),
                message_id: EventId::from_verified(format!("outbox-{}", context.command_id)),
                payload: serde_json::json!({"stream_id": self.stream_id.to_string()}),
            }],
            decision_hash: Hash256::ZERO,
        };
        match finalize_decision(decision) {
            Ok(decision) => DecisionOutcome::Accepted(decision),
            Err(e) => DecisionOutcome::Rejected {
                reason: Rejection::new(RejectionCode::PolicyViolation, e.to_string()),
                audit: None,
            },
        }
    }
}

impl Aggregate for TaskState {
    type Command = TaskCommand;
    type Event = EventPayload;
    type Rejection = Rejection;
    type ApplyError = ApplyError;

    fn decide(
        &self,
        command: TaskCommand,
        context: &CommandContext,
        policy: &PolicySnapshot,
    ) -> DecisionOutcome<EventPayload> {
        self.decide_with_env(command, context, policy, &GateEnv::default())
    }

    fn fold(&self, event: &EventPayload) -> Result<Self, ApplyError> {
        let mut next = self.clone();
        if let Some(status) = event_to_status(event) {
            let allowed = match event {
                EventPayload::TaskCreated(_) => {
                    self.version == StreamVersion::ZERO && self.status == TaskStatus::Open
                }
                EventPayload::TaskClosed(v) => close_outcome_allowed(self.status, &v.outcome),
                _ => self.status.can_transition_to(status),
            };
            if !allowed {
                return Err(ApplyError::Semantic(format!(
                    "invalid transition {} -> {}",
                    self.status.as_str(),
                    status.as_str()
                )));
            }
            next.status = status;
        }
        match event {
            EventPayload::TaskCreated(v) => {
                next.objective = v.objective.clone();
                next.required_capabilities = v.required_capabilities.clone();
                next.parent_task_id = v.parent_task_id.clone();
                next.priority = v.priority;
                next.scope = v.scope.clone();
                next.tenant = v.tenant.clone();
                next.input_ref = v.input_ref.clone();
                next.db_ref = v.db_ref.clone();
            }
            EventPayload::TaskClaimed(v) => {
                next.holder = Some(v.agent_did.clone());
                if self.status == TaskStatus::Rejected {
                    next.rework_loops += 1;
                }
            }
            EventPayload::TaskSubmitted(v) => {
                next.result_ref = Some(v.result_ref.clone());
            }
            EventPayload::TaskValidated(v) => {
                // actor is carried on the envelope, not the payload;
                // validators are recorded by the runtime projection.
                if !v.accepted {
                    next.holder = None;
                }
            }
            EventPayload::TaskClosed(_) => {
                next.closed = true;
                next.holder = None;
            }
            _ => {}
        }
        next.version = next.version.next();
        Ok(next)
    }
}

fn command_to_payload(command: TaskCommand, _context: &CommandContext) -> EventPayload {
    match command {
        TaskCommand::Create {
            objective,
            required_capabilities,
            parent_task_id,
            priority,
            scope,
            tenant,
            input_ref,
            db_ref,
        } => EventPayload::TaskCreated(TaskCreatedV1 {
            objective,
            required_capabilities,
            parent_task_id,
            priority,
            scope,
            tenant,
            input_ref,
            db_ref,
        }),
        TaskCommand::Assign { agent_did } => {
            EventPayload::TaskAssigned(TaskAssignedV1 { agent_did })
        }
        TaskCommand::Claim {
            agent_did,
            resource,
        } => EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did,
            resource,
        }),
        TaskCommand::Submit {
            result_ref,
            summary,
            confidence,
        } => EventPayload::TaskSubmitted(TaskSubmittedV1 {
            result_ref,
            summary,
            confidence,
        }),
        TaskCommand::Validate {
            accepted,
            confidence,
            critique,
        } => EventPayload::TaskValidated(TaskValidatedV1 {
            accepted,
            confidence,
            critique,
        }),
        TaskCommand::Close { outcome, reason } => {
            EventPayload::TaskClosed(TaskClosedV1 { outcome, reason })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(n: usize) -> Vec<EventPayload> {
        let mut events = vec![EventPayload::TaskCreated(TaskCreatedV1 {
            objective: "x".into(),
            required_capabilities: vec![],
            parent_task_id: None,
            priority: 0,
            scope: "public".into(),
            tenant: None,
            input_ref: None,
            db_ref: None,
        })];
        for i in 0..n {
            events.push(EventPayload::TaskClaimed(TaskClaimedV1 {
                agent_did: format!("did:key:a{i}"),
                resource: None,
            }));
            events.push(EventPayload::TaskValidated(TaskValidatedV1 {
                accepted: false,
                confidence: Confidence::ZERO,
                critique: String::new(),
            }));
        }
        events
    }

    #[test]
    fn transition_table_matches_python() {
        assert!(TaskStatus::Open.can_transition_to(TaskStatus::Assigned));
        assert!(TaskStatus::Open.can_transition_to(TaskStatus::InProgress));
        assert!(TaskStatus::Open.can_transition_to(TaskStatus::Closed));
        assert!(!TaskStatus::Open.can_transition_to(TaskStatus::Submitted));
        assert!(TaskStatus::Assigned.can_transition_to(TaskStatus::InProgress));
        assert!(!TaskStatus::Assigned.can_transition_to(TaskStatus::Closed));
        assert!(!TaskStatus::Closed.can_transition_to(TaskStatus::Open));
    }

    #[test]
    fn rework_loop_count_matches_python() {
        assert_eq!(count_rework_loops(claims(1).iter()), 0); // reject only, no re-claim
        let mut events = claims(1);
        events.push(EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did: "did:key:a0".into(),
            resource: None,
        }));
        assert_eq!(count_rework_loops(events.iter()), 1);
    }

    #[test]
    fn rejection_releases_holder() {
        let events = claims(1);
        assert_eq!(current_claim_holder(events.iter()), None);
    }

    #[test]
    fn resource_acquire_is_idempotent_and_conflicts() {
        let state = ResourceState::new("prod-db");
        let holder = ActorId::new("did:key:zA").unwrap();
        let task = StreamId::task("t1");
        let acquired = state.acquire(holder.clone(), task.clone()).unwrap();
        assert_eq!(acquired.acquire(holder, task.clone()).unwrap(), acquired);
        let other = ActorId::new("did:key:zB").unwrap();
        assert!(acquired.acquire(other, StreamId::task("t2")).is_err());
    }

    #[test]
    fn circuit_breaker_threshold_matches_python() {
        use agentrsi_types::{CommandId, CorrelationId, PolicyId, PolicyVersion, TenantId};

        let anchor = AnchorSpec {
            rework_threshold: 3,
            ..AnchorSpec::default()
        };
        let base_ctx = |actor: &str| CommandContext {
            command_id: CommandId::from_verified("cmd"),
            actor: ActorId::from_verified(actor),
            tenant: TenantId::from_verified("research"),
            correlation_id: CorrelationId::from_verified("task:t1"),
            causation_id: None,
            supplied_timestamp: "2026-01-01T00:00:00Z".into(),
            expected_version: StreamVersion::ZERO,
            policy_ref: PolicyRef {
                policy_id: PolicyId::from_verified("adl-task-governance"),
                version: PolicyVersion(1),
                content_hash: Hash256::ZERO,
                ruleset_hash: Hash256::ZERO,
            },
            request_hash: Hash256::from_bytes([1; 32]),
        };
        let policy = anchor.to_policy_snapshot(base_ctx("planner").policy_ref.clone());
        let mut state = TaskState {
            stream_id: StreamId::task("t1"),
            ..TaskState::default()
        };
        let env = |state: &mut TaskState, actor: &str| GateEnv {
            known_capabilities: Some(vec![]),
            known_parents: Some(vec![]),
            active_actors: Some(vec![ActorId::from_verified(actor)]),
            resource_state: Some(ResourceState::new(format!("res:{}", state.stream_id))),
        };
        let accept = |state: &mut TaskState, command: TaskCommand, actor: &str| {
            let mut ctx = base_ctx(actor);
            ctx.expected_version = state.version;
            let env = env(state, actor);
            match state.decide_with_env(command, &ctx, &policy, &env) {
                DecisionOutcome::Accepted(d) => {
                    for payload in &d.events {
                        *state = state.fold(payload).expect("fold");
                    }
                    true
                }
                DecisionOutcome::Rejected { .. } => false,
            }
        };

        assert!(accept(
            &mut state,
            TaskCommand::Create {
                objective: "x".into(),
                required_capabilities: vec![],
                parent_task_id: None,
                priority: 0,
                scope: "public".into(),
                tenant: None,
                input_ref: None,
                db_ref: None,
            },
            "planner",
        ));
        let claim = || TaskCommand::Claim {
            agent_did: "did:key:worker".into(),
            resource: None,
        };
        let submit = || TaskCommand::Submit {
            result_ref: "r".into(),
            summary: String::new(),
            confidence: Confidence::ZERO,
        };
        let reject = || TaskCommand::Validate {
            accepted: false,
            confidence: Confidence::ZERO,
            critique: String::new(),
        };

        // Reject 1: prior loops 0 -> loop 1 < 3, allowed.
        assert!(accept(&mut state, claim(), "did:key:worker"));
        assert_eq!(state.rework_loops, 0);
        assert!(accept(&mut state, submit(), "did:key:worker"));
        assert!(accept(&mut state, reject(), "did:key:validator"));
        // Reject 2: prior loops 1 -> loop 2 < 3, allowed.
        assert!(accept(&mut state, claim(), "did:key:worker"));
        assert_eq!(state.rework_loops, 1);
        assert!(accept(&mut state, submit(), "did:key:worker"));
        assert!(accept(&mut state, reject(), "did:key:validator"));
        // Reject 3: prior loops 2 -> loop 3 >= 3, refused.
        assert!(accept(&mut state, claim(), "did:key:worker"));
        assert_eq!(state.rework_loops, 2);
        assert!(accept(&mut state, submit(), "did:key:worker"));
        let mut ctx = base_ctx("did:key:validator");
        ctx.expected_version = state.version;
        let env = env(&mut state, "did:key:validator");
        let outcome = state.decide_with_env(reject(), &ctx, &policy, &env);
        match outcome {
            DecisionOutcome::Rejected { reason, .. } => {
                assert_eq!(reason.code, RejectionCode::ReworkThreshold);
            }
            DecisionOutcome::Accepted(_) => panic!("third rejection must hit the circuit breaker"),
        }
    }

    #[test]
    fn anchor_hash_is_deterministic() {
        assert_eq!(
            AnchorSpec::default().anchor_hash(),
            AnchorSpec::default().anchor_hash()
        );
    }
}
