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

fn backoff_duration(config: &OutboxWorkerConfig, attempts: i32) -> ChronoDuration {
    let exp = u32::try_from(attempts.saturating_sub(1).clamp(0, 30)).unwrap_or(30);
    let ms = config
        .base_backoff_ms
        .saturating_mul(1_i64 << exp)
        .min(config.max_backoff_ms);
    ChronoDuration::try_milliseconds(ms).unwrap_or(ChronoDuration::zero())
}

fn permanent_error_class(outcome: &Settle) -> &'static str {
    match outcome {
        Settle::SessionInvalid => LabelerCallError::SessionInvalid.error_class(),
        Settle::Retry(_) => "transient_exhausted",
        Settle::Permanent(_) => LabelerCallError::Permanent(String::new()).error_class(),
        Settle::Delivered | Settle::Revoked => "unknown",
    }
}

fn resolve_settlement(
    metrics: &OutboxMetrics,
    config: &OutboxWorkerConfig,
    item: &Claimed,
    outcome: Settle,
    now: DateTime<Utc>,
) -> (&'static str, DateTime<Utc>, Option<String>) {
    let error_class = permanent_error_class(&outcome);
    let (status, next, err): (&'static str, DateTime<Utc>, Option<String>) = match outcome {
        Settle::Delivered => {
            metrics.delivered_total.fetch_add(1, Ordering::Relaxed);
            (STATUS_DELIVERED, now, None)
        }
        Settle::SessionInvalid => {
            metrics
                .session_invalid_total
                .fetch_add(1, Ordering::Relaxed);
            let msg = LabelerCallError::SessionInvalid.to_string();
            if item.attempts >= config.max_attempts {
                metrics
                    .failed_permanent_total
                    .fetch_add(1, Ordering::Relaxed);
                (STATUS_FAILED_PERMANENT, now, Some(msg))
            } else {
                (
                    STATUS_PENDING,
                    now + backoff_duration(config, item.attempts),
                    Some(msg),
                )
            }
        }
        Settle::Revoked => {
            metrics
                .revoked_by_space_total
                .fetch_add(1, Ordering::Relaxed);
            (
                STATUS_REVOKED_BY_SPACE,
                now,
                Some(LabelerCallError::SpaceForbidden.to_string()),
            )
        }
        Settle::Retry(m) => {
            metrics
                .transient_retry_total
                .fetch_add(1, Ordering::Relaxed);
            if item.attempts >= config.max_attempts {
                metrics
                    .failed_permanent_total
                    .fetch_add(1, Ordering::Relaxed);
                (STATUS_FAILED_PERMANENT, now, Some(m))
            } else {
                (
                    STATUS_PENDING,
                    now + backoff_duration(config, item.attempts),
                    Some(m),
                )
            }
        }
        Settle::Permanent(m) => {
            metrics
                .failed_permanent_total
                .fetch_add(1, Ordering::Relaxed);
            (STATUS_FAILED_PERMANENT, now, Some(m))
        }
    };
    if status == STATUS_FAILED_PERMANENT {
        tracing::error!(
            outbox_id = item.id,
            tenant_did = %item.tenant_did,
            op = %item.op,
            attempts = item.attempts,
            error_class,
            "space label outbox item failed permanently"
        );
    }
    (status, next, err)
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
            Err(
                e @ (LabelerCallError::AlreadyExists
                | LabelerCallError::NotFound
                | LabelerCallError::TooLarge),
            ) => {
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
        let (status, next, err) =
            resolve_settlement(&self.metrics, &self.config, item, outcome, now);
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
                .map_err(crate::store::ozone_pg::pool_err)?;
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
                .map_err(crate::store::ozone_pg::pool_err)?;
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
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                () = self.wakeup.notified() => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tracing::field::{Field, Visit};
    use tracing::{Event, Level, Metadata, Subscriber};

    #[derive(Default)]
    struct FieldCollector(Vec<(String, String)>);

    impl Visit for FieldCollector {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.push((field.name().to_owned(), format!("{value:?}")));
        }
    }

    #[derive(Default)]
    struct CaptureSubscriber {
        events: Mutex<Vec<(Level, Vec<(String, String)>)>>,
    }

    impl Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut collector = FieldCollector::default();
            event.record(&mut collector);
            if let Ok(mut guard) = self.events.lock() {
                guard.push((*event.metadata().level(), collector.0));
            }
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    fn sample_item(attempts: i32) -> Claimed {
        Claimed {
            id: 42,
            tenant_did: "did:plc:labeler0001".to_owned(),
            op: OUTBOX_OP_CREATE.to_owned(),
            payload: serde_json::json!({
                "space": "at:space/did:plc:secret-space/rkey",
                "subject_key": "secret-subject-key",
                "author_did": "did:plc:secret-author",
            }),
            attempts,
        }
    }

    #[test]
    fn permanent_failures_emit_error_log_across_all_three_paths_without_private_fields() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("valid ts");
        let cfg = OutboxWorkerConfig {
            max_attempts: 3,
            ..OutboxWorkerConfig::default()
        };
        let cases = vec![
            (
                "session_invalid_exhausted",
                sample_item(3),
                Settle::SessionInvalid,
                "session_invalid",
                None,
            ),
            (
                "retry_exhausted",
                sample_item(3),
                Settle::Retry(
                    "upstream 503 for at:space/did:plc:leaked-space/rkey by did:plc:leaked-author"
                        .to_owned(),
                ),
                "transient_exhausted",
                Some(
                    "upstream 503 for at:space/did:plc:leaked-space/rkey by did:plc:leaked-author",
                ),
            ),
            (
                "permanent_immediate",
                sample_item(1),
                Settle::Permanent(
                    "bad payload for at:space/did:plc:leaked-space/rkey by did:plc:leaked-author"
                        .to_owned(),
                ),
                "permanent",
                Some("bad payload for at:space/did:plc:leaked-space/rkey by did:plc:leaked-author"),
            ),
        ];

        for (label, item, outcome, expected_class, expected_db_err) in cases {
            let sub = Arc::new(CaptureSubscriber::default());
            let metrics = OutboxMetrics::default();
            let (status, _, db_err) = tracing::subscriber::with_default(Arc::clone(&sub), || {
                resolve_settlement(&metrics, &cfg, &item, outcome, now)
            });
            assert_eq!(status, STATUS_FAILED_PERMANENT, "{label}");
            if let Some(expected_msg) = expected_db_err {
                assert_eq!(db_err.as_deref(), Some(expected_msg), "{label}");
            }
            assert_eq!(
                OutboxMetrics::get(&metrics.failed_permanent_total),
                1,
                "{label}"
            );

            let events = sub.events.lock().expect("lock");
            assert_eq!(events.len(), 1, "expected 1 error event for {label}");
            let (level, fields) = &events[0];
            assert_eq!(*level, Level::ERROR, "{label}");

            let field_names: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
            for required in ["outbox_id", "tenant_did", "op", "attempts", "error_class"] {
                assert!(
                    field_names.contains(&required),
                    "{label}: missing field {required} in {fields:?}"
                );
            }
            assert!(
                !field_names.contains(&"reason"),
                "{label}: raw reason field must not be logged: {fields:?}"
            );
            let logged_class = fields
                .iter()
                .find(|(k, _)| k == "error_class")
                .map(|(_, v)| v.as_str());
            assert_eq!(
                logged_class,
                Some(format!("{expected_class:?}").as_str()),
                "{label}: unexpected error_class in {fields:?}"
            );
            let rendered = format!("{fields:?}");
            for forbidden in [
                "space_uri",
                "subject_key",
                "author_did",
                "secret-space",
                "secret-subject",
                "secret-author",
                "leaked-space",
                "leaked-author",
                "at:space/",
                "upstream 503",
                "bad payload",
            ] {
                assert!(
                    !rendered.contains(forbidden),
                    "{label}: leaked forbidden token {forbidden} in {rendered}"
                );
            }
        }
    }

    #[test]
    fn non_permanent_settlements_do_not_emit_error_log() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("valid ts");
        let cfg = OutboxWorkerConfig {
            max_attempts: 3,
            ..OutboxWorkerConfig::default()
        };
        let sub = Arc::new(CaptureSubscriber::default());
        let metrics = OutboxMetrics::default();

        tracing::subscriber::with_default(Arc::clone(&sub), || {
            let (s1, _, _) =
                resolve_settlement(&metrics, &cfg, &sample_item(1), Settle::Delivered, now);
            assert_eq!(s1, STATUS_DELIVERED);
            let (s2, _, _) =
                resolve_settlement(&metrics, &cfg, &sample_item(1), Settle::SessionInvalid, now);
            assert_eq!(s2, STATUS_PENDING);
            let (s3, _, _) = resolve_settlement(
                &metrics,
                &cfg,
                &sample_item(2),
                Settle::Retry("502".to_owned()),
                now,
            );
            assert_eq!(s3, STATUS_PENDING);
            let (s4, _, _) =
                resolve_settlement(&metrics, &cfg, &sample_item(1), Settle::Revoked, now);
            assert_eq!(s4, STATUS_REVOKED_BY_SPACE);
        });

        assert_eq!(OutboxMetrics::get(&metrics.failed_permanent_total), 0);
        let events = sub.events.lock().expect("lock");
        assert!(
            events.is_empty(),
            "unexpected non-empty events: {events:?}"
        );
    }

    #[tokio::test]
    async fn run_exits_when_shutdown_sender_is_dropped() {
        struct FixedClock(DateTime<Utc>);
        impl Clock for FixedClock {
            fn now(&self) -> DateTime<Utc> {
                self.0
            }
        }
        struct UnusedClient;
        #[async_trait::async_trait]
        impl LabelerXrpcClient for UnusedClient {
            async fn get_delegation_token(
                &self,
                _: &Did,
                _: &rsky_moderation_core::SpaceRef,
            ) -> Result<String, LabelerCallError> {
                Err(LabelerCallError::Permanent("unused".to_owned()))
            }
            async fn get_client_attestation(
                &self,
                _: &str,
            ) -> Result<crate::space_remote::ClientAttestation, LabelerCallError> {
                Err(LabelerCallError::Permanent("unused".to_owned()))
            }
            async fn space_create_record(
                &self,
                _: &Did,
                _: SpaceCreateRecord,
            ) -> Result<crate::space_remote::CreateRecordOutput, LabelerCallError> {
                Err(LabelerCallError::Permanent("unused".to_owned()))
            }
            async fn space_delete_record(
                &self,
                _: &Did,
                _: SpaceDeleteRecord,
            ) -> Result<(), LabelerCallError> {
                Err(LabelerCallError::Permanent("unused".to_owned()))
            }
            async fn space_get_record(
                &self,
                _: &Did,
                _: crate::space_remote::SpaceGetRecord,
            ) -> Result<Option<Value>, LabelerCallError> {
                Err(LabelerCallError::Permanent("unused".to_owned()))
            }
            async fn space_get_blob(
                &self,
                _: &Did,
                _: crate::space_remote::SpaceGetBlob,
            ) -> Result<Option<crate::space_remote::SpaceBlob>, LabelerCallError> {
                Err(LabelerCallError::Permanent("unused".to_owned()))
            }
        }

        let mut cfg = deadpool_postgres::Config::new();
        cfg.url = Some("postgres://127.0.0.1:1/unused".to_owned());
        let pool = cfg
            .create_pool(Some(deadpool_postgres::Runtime::Tokio1), tokio_postgres::NoTls)
            .expect("pool");
        let worker = SpaceLabelOutboxWorker::new(
            pool,
            Arc::new(UnusedClient),
            Arc::new(FixedClock(
                DateTime::from_timestamp(1_800_000_000, 0).expect("ts"),
            )),
            Arc::new(Notify::new()),
            OutboxWorkerConfig {
                poll_interval: Duration::from_secs(60),
                ..OutboxWorkerConfig::default()
            },
        );
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(async move {
            worker.run(rx).await;
        });
        drop(tx);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("worker must exit promptly when shutdown sender drops")
            .expect("task join");
    }
}
