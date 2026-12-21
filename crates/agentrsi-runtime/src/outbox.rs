//! Trusted, tenant-scoped outbox consumer.
//!
//! The consumer leases due messages for one tenant, invokes a destination
//! handler, and acknowledges or releases each message. A stale lease (another
//! consumer reclaimed it) cannot be acknowledged or failed by the old owner.

use agentrsi_store::EventStore;
use agentrsi_types::{AppendError, OutboxMessage, TenantId};

use crate::RuntimeError;

/// Timing and batch bounds for one consumer pass over one tenant.
#[derive(Clone, Copy, Debug)]
pub struct OutboxBatch<'a> {
    pub tenant: &'a TenantId,
    pub now: &'a str,
    pub lease_until: &'a str,
    pub retry_at: &'a str,
    pub limit: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboxRunReport {
    pub claimed: usize,
    pub published: usize,
    pub failed: usize,
    /// Messages whose lease was lost before ack/release (for example after a
    /// long handler call exceeded the lease).
    pub stale_leases: usize,
}

pub struct OutboxConsumer<'a, S: EventStore> {
    store: &'a S,
    consumer_id: String,
}

impl<'a, S: EventStore> OutboxConsumer<'a, S> {
    pub fn new(store: &'a S, consumer_id: impl Into<String>) -> Result<Self, RuntimeError> {
        let consumer_id = consumer_id.into();
        if consumer_id.trim().is_empty() {
            return Err(RuntimeError::InvalidContext(
                "outbox consumer id must not be empty".into(),
            ));
        }
        Ok(Self { store, consumer_id })
    }

    pub fn consumer_id(&self) -> &str {
        &self.consumer_id
    }

    /// Claim and process at most `batch.limit` due messages for one tenant.
    /// Handler success acknowledges the message; a handler error releases it
    /// back to pending at `batch.retry_at`.
    pub fn run_once<F>(
        &self,
        batch: &OutboxBatch<'_>,
        mut handler: F,
    ) -> Result<OutboxRunReport, AppendError>
    where
        F: FnMut(&OutboxMessage) -> Result<(), String>,
    {
        let claimed = self.store.claim_outbox(
            batch.tenant,
            &self.consumer_id,
            batch.limit,
            batch.now,
            batch.lease_until,
        )?;
        let mut report = OutboxRunReport {
            claimed: claimed.len(),
            ..OutboxRunReport::default()
        };
        for message in claimed {
            match handler(&message) {
                Ok(()) => {
                    if self.store.ack_outbox(
                        batch.tenant,
                        &message.message_id,
                        &self.consumer_id,
                        batch.now,
                    )? {
                        report.published += 1;
                    } else {
                        report.stale_leases += 1;
                    }
                }
                Err(_) => {
                    if self.store.fail_outbox(
                        batch.tenant,
                        &message.message_id,
                        &self.consumer_id,
                        batch.retry_at,
                    )? {
                        report.failed += 1;
                    } else {
                        report.stale_leases += 1;
                    }
                }
            }
        }
        Ok(report)
    }
}
