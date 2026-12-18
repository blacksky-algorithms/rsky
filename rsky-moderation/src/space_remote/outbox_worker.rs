use crate::clock::Clock;
use crate::space_remote::{
    LabelerCallError, LabelerXrpcClient, SpaceCreateRecord, SpaceDeleteRecord,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use deadpool_postgres::Pool;
use rsky_moderation_core::space_sm::{OUTBOX_OP_CREATE, OUTBOX_OP_DELETE};
use rsky_moderation_core::{Did, ModError};
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

pub const STATUS_PENDING: &str = "pending";
pub const STATUS_IN_FLIGHT: &str = "in_flight";
pub const STATUS_DELIVERED: &str = "delivered";
pub const STATUS_REVOKED_BY_SPACE: &str = "revoked_by_space";
pub const STATUS_FAILED_PERMANENT: &str = "failed_permanent";

/// Claims only the head-of-line item per `(tenant_did, subject_key)` so an
/// apply followed by a reverse can never be delivered out of order.
pub const SQL_CLAIM_HEAD_OF_LINE: &str = r#"
WITH claimable AS (
    SELECT o.id
    FROM rsky_mod.space_label_outbox o
    WHERE o.status = 'pending'
      AND o.next_attempt_at <= $1
      AND ($3::text[] IS NULL OR o.tenant_did = ANY($3::text[]))
      AND NOT EXISTS (
          SELECT 1 FROM rsky_mod.space_label_outbox earlier
          WHERE earlier.tenant_did = o.tenant_did
            AND earlier.subject_key = o.subject_key
            AND earlier.status IN ('pending', 'in_flight')
            AND earlier.id < o.id
      )
    ORDER BY o.id ASC
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
UPDATE rsky_mod.space_label_outbox u
SET status = 'in_flight', attempts = u.attempts + 1, updated_at = $1
FROM claimable
WHERE u.id = claimable.id
RETURNING u.id, u.tenant_did, u.op, u.payload_json, u.attempts
"#;

pub const SQL_RECLAIM_STALE_IN_FLIGHT: &str = r#"
UPDATE rsky_mod.space_label_outbox
SET status = 'pending', updated_at = $1
WHERE status = 'in_flight' AND updated_at < $2
  AND ($3::text[] IS NULL OR tenant_did = ANY($3::text[]))
"#;

pub const SQL_SETTLE_OUTBOX_ITEM: &str = r#"
UPDATE rsky_mod.space_label_outbox
SET status = $2, next_attempt_at = $3, last_error = $4, updated_at = $5
WHERE id = $1 AND status = 'in_flight' AND attempts = $6
"#;

#[derive(Debug, Default)]
pub struct OutboxMetrics {
    pub delivered_total: AtomicU64,
    pub session_invalid_total: AtomicU64,
    pub revoked_by_space_total: AtomicU64,
    pub transient_retry_total: AtomicU64,
    pub failed_permanent_total: AtomicU64,
}

impl OutboxMetrics {
    pub fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone)]
pub struct OutboxWorkerConfig {
    pub batch_size: i64,
    pub base_backoff_ms: i64,
    pub max_backoff_ms: i64,
    pub max_attempts: i32,
    pub in_flight_lease_secs: i64,
    pub poll_interval: Duration,
    pub tenant_dids: Option<Vec<String>>,
}

impl Default for OutboxWorkerConfig {
    fn default() -> Self {
        Self {
            batch_size: 50,
            base_backoff_ms: 1_000,
            max_backoff_ms: 15 * 60 * 1_000,
            max_attempts: 20,
            in_flight_lease_secs: 300,
            poll_interval: Duration::from_secs(5),
            tenant_dids: None,
        }
    }
}

struct Claimed {
    id: i64,
    tenant_did: String,
    op: String,
    payload: Value,
    attempts: i32,
}

enum Settle {
    Delivered,
    Retry(String),
    SessionInvalid,
    Revoked,
    Permanent(String),
}

pub struct SpaceLabelOutboxWorker {
    pool: Pool,
    client: Arc<dyn LabelerXrpcClient>,
    clock: Arc<dyn Clock>,
    wakeup: Arc<Notify>,
    metrics: Arc<OutboxMetrics>,
    config: OutboxWorkerConfig,
}

fn pg_err(e: tokio_postgres::Error) -> ModError {
    ModError::Internal(format!("postgres error: {e}"))
}

impl SpaceLabelOutboxWorker {
    pub fn new(
        pool: Pool,
        client: Arc<dyn LabelerXrpcClient>,
        clock: Arc<dyn Clock>,
        wakeup: Arc<Notify>,
        config: OutboxWorkerConfig,
    ) -> Self {
        Self {
            pool,
            client,
            clock,
            wakeup,
            metrics: Arc::new(OutboxMetrics::default()),
            config,
        }
    }

    pub fn metrics(&self) -> Arc<OutboxMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn notify(&self) {
        self.wakeup.notify_one();
    }

    fn backoff(&self, attempts: i32) -> ChronoDuration {
        let exp = u32::try_from(attempts.saturating_sub(1).clamp(0, 30)).unwrap_or(30);
        let ms = self
            .config
            .base_backoff_ms
            .saturating_mul(1_i64 << exp)
            .min(self.config.max_backoff_ms);
        ChronoDuration::try_milliseconds(ms).unwrap_or(ChronoDuration::zero())
    }

    async fn deliver(&self, item: &Claimed) -> Settle {
        let Ok(labeler) = Did::parse(item.tenant_did.clone()) else {
            return Settle::Permanent("invalid labeler did".to_owned());
        };
        let result = match item.op.as_str() {
            OUTBOX_OP_CREATE => {
                match serde_json::from_value::<SpaceCreateRecord>(item.payload.clone()) {
                    Ok(req) => match self.client.space_create_record(&labeler, req).await {
                        Ok(_) | Err(LabelerCallError::AlreadyExists) => Ok(()),
                        Err(LabelerCallError::NotFound) => Err(LabelerCallError::Permanent(
                            "create returned not found".to_owned(),
                        )),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(LabelerCallError::Permanent(format!("bad payload: {e}"))),
                }
            }
            OUTBOX_OP_DELETE => {
                match serde_json::from_value::<SpaceDeleteRecord>(item.payload.clone()) {
                    Ok(req) => match self.client.space_delete_record(&labeler, req).await {
                        Ok(()) | Err(LabelerCallError::NotFound) => Ok(()),
                        Err(LabelerCallError::AlreadyExists) => Err(LabelerCallError::Permanent(
                            "delete returned conflict".to_owned(),
                        )),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(LabelerCallError::Permanent(format!("bad payload: {e}"))),
                }
            }
            _ => Err(LabelerCallError::Permanent("unknown outbox op".to_owned())),
        };
        match result {
            Ok(()) => Settle::Delivered,
            Err(LabelerCallError::SessionInvalid) => Settle::SessionInvalid,
            Err(LabelerCallError::SpaceForbidden) => Settle::Revoked,
            Err(LabelerCallError::Transient(m)) => Settle::Retry(m),
            Err(e @ (LabelerCallError::AlreadyExists | LabelerCallError::NotFound)) => {
                Settle::Permanent(e.to_string())
            }
            Err(LabelerCallError::Permanent(m)) => Settle::Permanent(m),
        }
    }

    async fn settle(
        &self,
        client: &deadpool_postgres::Object,
        item: &Claimed,
        outcome: Settle,
        now: DateTime<Utc>,
    ) -> Result<(), ModError> {
        let (status, next, err): (&str, DateTime<Utc>, Option<String>) = match outcome {
            Settle::Delivered => {
                self.metrics.delivered_total.fetch_add(1, Ordering::Relaxed);
                (STATUS_DELIVERED, now, None)
            }
            Settle::SessionInvalid => {
                self.metrics
                    .session_invalid_total
                    .fetch_add(1, Ordering::Relaxed);
                let msg = LabelerCallError::SessionInvalid.to_string();
                if item.attempts >= self.config.max_attempts {
                    self.metrics
                        .failed_permanent_total
                        .fetch_add(1, Ordering::Relaxed);
                    (STATUS_FAILED_PERMANENT, now, Some(msg))
                } else {
                    (STATUS_PENDING, now + self.backoff(item.attempts), Some(msg))
                }
            }
            Settle::Revoked => {
                self.metrics
                    .revoked_by_space_total
                    .fetch_add(1, Ordering::Relaxed);
                (
                    STATUS_REVOKED_BY_SPACE,
                    now,
                    Some(LabelerCallError::SpaceForbidden.to_string()),
                )
            }
            Settle::Retry(m) => {
                self.metrics
                    .transient_retry_total
                    .fetch_add(1, Ordering::Relaxed);
                if item.attempts >= self.config.max_attempts {
                    self.metrics
                        .failed_permanent_total
                        .fetch_add(1, Ordering::Relaxed);
                    (STATUS_FAILED_PERMANENT, now, Some(m))
                } else {
                    (STATUS_PENDING, now + self.backoff(item.attempts), Some(m))
                }
            }
            Settle::Permanent(m) => {
                self.metrics
                    .failed_permanent_total
                    .fetch_add(1, Ordering::Relaxed);
                (STATUS_FAILED_PERMANENT, now, Some(m))
            }
        };
        client
            .execute(
                SQL_SETTLE_OUTBOX_ITEM,
                &[&item.id, &status, &next, &err, &now, &item.attempts],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Claims and delivers one batch. Returns how many items were attempted.
    pub async fn drain_once(&self) -> Result<usize, ModError> {
        let mut claimed = {
            let client = self
                .pool
                .get()
                .await
                .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))?;
            let now = self.clock.now();
            let lease = ChronoDuration::try_seconds(self.config.in_flight_lease_secs)
                .unwrap_or(ChronoDuration::zero());
            let lease_cutoff = now.checked_sub_signed(lease).unwrap_or(now);
            client
                .execute(
                    SQL_RECLAIM_STALE_IN_FLIGHT,
                    &[&now, &lease_cutoff, &self.config.tenant_dids],
                )
                .await
                .map_err(pg_err)?;
            let rows = client
                .query(
                    SQL_CLAIM_HEAD_OF_LINE,
                    &[&now, &self.config.batch_size, &self.config.tenant_dids],
                )
                .await
                .map_err(pg_err)?;
            rows.iter()
                .map(|r| {
                    Ok(Claimed {
                        id: r.try_get("id").map_err(pg_err)?,
                        tenant_did: r.try_get("tenant_did").map_err(pg_err)?,
                        op: r.try_get("op").map_err(pg_err)?,
                        payload: r.try_get("payload_json").map_err(pg_err)?,
                        attempts: r.try_get("attempts").map_err(pg_err)?,
                    })
                })
                .collect::<Result<Vec<_>, ModError>>()?
        };
        claimed.sort_by_key(|c| c.id);
        for item in &claimed {
            let outcome = self.deliver(item).await;
            let client = self
                .pool
                .get()
                .await
                .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))?;
            if let Err(e) = self.settle(&client, item, outcome, self.clock.now()).await {
                tracing::warn!(
                    outbox_id = item.id,
                    error = e.xrpc_error_name(),
                    "failed to settle space outbox item"
                );
            }
        }
        Ok(claimed.len())
    }

    pub async fn run(&self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                return;
            }
            let processed = match self.drain_once().await {
                Ok(n) => n,
                Err(e) => {
                    tracing::warn!(
                        error = e.xrpc_error_name(),
                        "space label outbox drain failed"
                    );
                    0
                }
            };
            if *shutdown.borrow() {
                return;
            }
            let wait = if processed > 0 {
                Duration::ZERO
            } else {
                self.config.poll_interval
            };
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
                () = self.wakeup.notified() => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }
}
