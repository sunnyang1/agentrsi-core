//! Synchronous service façade (blueprint R5). The service layer owns
//! authentication-injected contexts, quota checks and stream execution;
//! the kernel itself remains pure and IO-free.

use agentrsi_store::EventStore;
use agentrsi_types::{
    AppendReceipt, CommandContext, EventPayload, PolicySnapshot, StreamId, TenantId,
};
use thiserror::Error;

use crate::quota::{QuotaError, QuotaRegistry, UsageCounters};
use crate::{execute_on_stream, EnvelopeFactory, RuntimeError};
use agentrsi_engine::Aggregate;

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("runtime: {0}")]
    Runtime(#[from] RuntimeError),
    #[error("quota: {0}")]
    Quota(#[from] QuotaError),
    #[error("missing authenticated context")]
    Unauthenticated,
}

/// A thin service that binds one aggregate to one store. No global state and
/// no implicit clock: the caller supplies every `CommandContext`.
pub struct KernelService<'a, S: EventStore> {
    pub store: &'a S,
    pub factory: EnvelopeFactory,
    pub quotas: QuotaRegistry,
}

impl<'a, S: EventStore> KernelService<'a, S> {
    pub fn new(store: &'a S) -> Self {
        Self {
            store,
            factory: EnvelopeFactory::new("evt"),
            quotas: QuotaRegistry::default(),
        }
    }

    pub fn execute<A>(
        &self,
        aggregate: &A,
        stream_id: &StreamId,
        command: A::Command,
        context: &CommandContext,
        policy: &PolicySnapshot,
        usage: &UsageCounters,
    ) -> Result<AppendReceipt, ServiceError>
    where
        A: Aggregate<Event = EventPayload> + Clone,
        A::Command: serde::Serialize,
    {
        if context.actor.as_str().is_empty() {
            return Err(ServiceError::Unauthenticated);
        }
        self.quotas.check(&context.tenant, usage)?;
        Ok(execute_on_stream(
            aggregate,
            stream_id,
            command,
            context,
            policy,
            self.store,
            &self.factory,
        )?)
    }
}

/// Tenant is derived from the authenticated context, never from the command
/// payload. This helper prevents a client from supplying a mismatched tenant.
pub fn assert_tenant(context: &CommandContext, expected: &TenantId) -> Result<(), ServiceError> {
    if &context.tenant != expected {
        return Err(ServiceError::Unauthenticated);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_store::InMemoryEventStore;
    use agentrsi_types::*;

    fn context() -> CommandContext {
        CommandContext {
            command_id: CommandId::from_verified("cmd-1"),
            actor: ActorId::from_verified("planner"),
            tenant: TenantId::new("research").unwrap(),
            correlation_id: CorrelationId::from_verified("corr-1"),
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
        }
    }

    #[test]
    fn service_rejects_unauthenticated_context() {
        let store = InMemoryEventStore::new();
        let service = KernelService::new(&store);
        let mut ctx = context();
        ctx.actor = ActorId::from_verified("");
        let anchor = agentrsi_governance::AnchorSpec::default();
        let policy = anchor.to_policy_snapshot(ctx.policy_ref.clone());
        let outcome = service.execute(
            &agentrsi_governance::TaskState::default(),
            &StreamId::task("t1"),
            agentrsi_governance::TaskCommand::Create {
                objective: "x".into(),
                required_capabilities: vec![],
                parent_task_id: None,
                priority: 0,
                scope: "public".into(),
                tenant: None,
                input_ref: None,
                db_ref: None,
            },
            &ctx,
            &policy,
            &UsageCounters::default(),
        );
        assert!(matches!(outcome, Err(ServiceError::Unauthenticated)));
    }
}
