//! Multi-tenant quotas (blueprint R5). Pure: no clock, no IO.
//! Counters for a period are injected by the caller; the kernel only decides.

use agentrsi_types::TenantId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QuotaError {
    #[error("quota exceeded: {resource} {used}/{limit}")]
    Exceeded {
        resource: String,
        used: u64,
        limit: u64,
    },
    #[error("unknown tenant: {0}")]
    UnknownTenant(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaLimits {
    pub api_calls_per_day: u64,
    pub api_calls_per_month: u64,
    pub registered_entities_per_day: u64,
    pub registered_entities_per_month: u64,
}

impl Default for QuotaLimits {
    fn default() -> Self {
        Self {
            api_calls_per_day: 10_000,
            api_calls_per_month: 200_000,
            registered_entities_per_day: 1_000,
            registered_entities_per_month: 10_000,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageCounters {
    pub api_calls_day: u64,
    pub api_calls_month: u64,
    pub registered_entities_day: u64,
    pub registered_entities_month: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaRegistry {
    pub tenants: std::collections::BTreeMap<String, QuotaLimits>,
}

impl QuotaRegistry {
    pub fn set(&mut self, tenant: &TenantId, limits: QuotaLimits) {
        self.tenants.insert(tenant.to_string(), limits);
    }

    pub fn check(&self, tenant: &TenantId, usage: &UsageCounters) -> Result<(), QuotaError> {
        let limits = self
            .tenants
            .get(tenant.as_str())
            .ok_or_else(|| QuotaError::UnknownTenant(tenant.to_string()))?;
        check_pair(
            "api_calls_day",
            usage.api_calls_day,
            limits.api_calls_per_day,
        )?;
        check_pair(
            "api_calls_month",
            usage.api_calls_month,
            limits.api_calls_per_month,
        )?;
        check_pair(
            "registered_entities_day",
            usage.registered_entities_day,
            limits.registered_entities_per_day,
        )?;
        check_pair(
            "registered_entities_month",
            usage.registered_entities_month,
            limits.registered_entities_per_month,
        )?;
        Ok(())
    }
}

fn check_pair(resource: &str, used: u64, limit: u64) -> Result<(), QuotaError> {
    if used >= limit {
        Err(QuotaError::Exceeded {
            resource: resource.into(),
            used,
            limit,
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_allows_within_limit_and_rejects_at_boundary() {
        let tenant = TenantId::new("research").unwrap();
        let mut registry = QuotaRegistry::default();
        registry.set(
            &tenant,
            QuotaLimits {
                api_calls_per_day: 2,
                api_calls_per_month: 10,
                registered_entities_per_day: 1,
                registered_entities_per_month: 5,
            },
        );
        let usage = UsageCounters {
            api_calls_day: 1,
            api_calls_month: 1,
            ..Default::default()
        };
        assert!(registry.check(&tenant, &usage).is_ok());
        let at_limit = UsageCounters {
            api_calls_day: 2,
            ..usage
        };
        assert_eq!(
            registry.check(&tenant, &at_limit),
            Err(QuotaError::Exceeded {
                resource: "api_calls_day".into(),
                used: 2,
                limit: 2
            })
        );
    }

    #[test]
    fn unknown_tenant_is_not_silently_allowed() {
        let registry = QuotaRegistry::default();
        assert!(registry
            .check(
                &TenantId::new("missing").unwrap(),
                &UsageCounters::default()
            )
            .is_err());
    }
}
