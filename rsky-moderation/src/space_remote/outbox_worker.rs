use crate::clock::Clock;
use crate::daemons::PdsPushClient;
use crate::space_remote::{LabelerCallError, LabelerXrpcClient, SpaceDeleteRecord, SpacePutRecord};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use deadpool_postgres::Pool;
use rsky_moderation_core::space_sm::{
    AppViewRecordTakedownPayload, OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN, OUTBOX_OP_APPVIEW_TAKEDOWN,
    OUTBOX_OP_CREATE, OUTBOX_OP_DELETE, OUTBOX_OP_PUT,
};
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

/// Claims only the head-of-line item per `(tenant_did, subject_key, destination_lane)` so an
/// apply followed by a reverse on the same destination can never be delivered out of order,
/// while PDS label ops and AppView takedown ops never head-of-line block each other.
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
            AND (earlier.op IN ('appview_takedown', 'appview_reverse_takedown'))
                = (o.op IN ('appview_takedown', 'appview_reverse_takedown'))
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
    appview_push: Option<Arc<dyn PdsPushClient>>,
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
            appview_push: None,
            clock,
            wakeup,
            metrics: Arc::new(OutboxMetrics::default()),
            config,
        }
    }

    pub fn with_appview_push(mut self, client: Arc<dyn PdsPushClient>) -> Self {
        self.appview_push = Some(client);
        self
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
            OUTBOX_OP_PUT | OUTBOX_OP_CREATE => {
                match serde_json::from_value::<SpacePutRecord>(item.payload.clone()) {
                    Ok(req) => match self.client.space_put_record(&labeler, req).await {
                        Ok(_) => Ok(()),
                        Err(LabelerCallError::AlreadyExists) => Err(LabelerCallError::Permanent(
                            "put returned conflict".to_owned(),
                        )),
                        Err(LabelerCallError::NotFound) => Err(LabelerCallError::Permanent(
                            "put returned not found".to_owned(),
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
            OUTBOX_OP_APPVIEW_TAKEDOWN | OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN => {
                return self.deliver_appview_takedown(item).await;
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
            ) => Settle::Permanent(e.to_string()),
            Err(LabelerCallError::Permanent(m)) => Settle::Permanent(m),
        }
    }

    async fn deliver_appview_takedown(&self, item: &Claimed) -> Settle {
        let payload =
            match serde_json::from_value::<AppViewRecordTakedownPayload>(item.payload.clone()) {
                Ok(p) => p,
                Err(e) => return Settle::Permanent(format!("bad appview payload: {e}")),
            };
        let is_takedown = item.op == OUTBOX_OP_APPVIEW_TAKEDOWN;
        if payload.applied != is_takedown || payload.uri.is_empty() || payload.cid.is_empty() {
            return Settle::Permanent("invalid appview takedown payload".to_owned());
        }
        let Some(appview) = self.appview_push.as_ref() else {
            tracing::error!(
                outbox_id = item.id,
                tenant_did = %item.tenant_did,
                op = %item.op,
                "space appview takedown outbox item cannot be delivered: appview push client is not configured"
            );
            return Settle::Permanent("appview push client is not configured".to_owned());
        };
        let takedown_ref = is_takedown.then(|| format!("BSKY-TAKEDOWN-{}", item.id));
        match appview
            .update_record_status(&payload.uri, &payload.cid, takedown_ref.as_deref())
            .await
        {
            Ok(()) => Settle::Delivered,
            Err(
                ModError::Unavailable(m)
                | ModError::BadGateway(m)
                | ModError::RateLimited(m)
                | ModError::Internal(m),
            ) => Settle::Retry(m),
            Err(other) => Settle::Permanent(other.to_string()),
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

    type CapturedEvent = (Level, Vec<(String, String)>);
    #[derive(Default)]
    struct CaptureSubscriber {
        events: Mutex<Vec<CapturedEvent>>,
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
            op: OUTBOX_OP_PUT.to_owned(),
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
        assert!(events.is_empty(), "unexpected non-empty events: {events:?}");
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
                _: crate::space_remote::SpaceCreateRecord,
            ) -> Result<crate::space_remote::CreateRecordOutput, LabelerCallError> {
                Err(LabelerCallError::Permanent("unused".to_owned()))
            }
            async fn space_put_record(
                &self,
                _: &Did,
                _: SpacePutRecord,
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
            .create_pool(
                Some(deadpool_postgres::Runtime::Tokio1),
                tokio_postgres::NoTls,
            )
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

    #[tokio::test]
    async fn deliver_put_does_not_swallow_already_exists_as_delivered() {
        struct FixedClock(DateTime<Utc>);
        impl Clock for FixedClock {
            fn now(&self) -> DateTime<Utc> {
                self.0
            }
        }
        struct ConflictClient;
        #[async_trait::async_trait]
        impl LabelerXrpcClient for ConflictClient {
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
                _: crate::space_remote::SpaceCreateRecord,
            ) -> Result<crate::space_remote::CreateRecordOutput, LabelerCallError> {
                Err(LabelerCallError::Permanent("unused".to_owned()))
            }
            async fn space_put_record(
                &self,
                _: &Did,
                _: SpacePutRecord,
            ) -> Result<crate::space_remote::CreateRecordOutput, LabelerCallError> {
                Err(LabelerCallError::AlreadyExists)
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
            .create_pool(
                Some(deadpool_postgres::Runtime::Tokio1),
                tokio_postgres::NoTls,
            )
            .expect("pool");
        let worker = SpaceLabelOutboxWorker::new(
            pool,
            Arc::new(ConflictClient),
            Arc::new(FixedClock(
                DateTime::from_timestamp(1_800_000_000, 0).expect("ts"),
            )),
            Arc::new(Notify::new()),
            OutboxWorkerConfig::default(),
        );
        let item = Claimed {
            id: 7,
            tenant_did: "did:plc:labeler0001".to_owned(),
            op: OUTBOX_OP_PUT.to_owned(),
            payload: serde_json::json!({
                "space": "at:space/did:plc:auth/app.bsky.feed.post/s1",
                "collection": "com.atproto.label.record",
                "rkey": "3k2yihcrp6f2c",
                "record": { "$type": "com.atproto.label.record" },
            }),
            attempts: 1,
        };
        let outcome = worker.deliver(&item).await;
        assert!(
            matches!(outcome, Settle::Permanent(_)),
            "AlreadyExists from space_put_record must fail permanently, not be swallowed as Delivered"
        );
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;
    use deadpool_postgres::{Config, Runtime};
    use serde_json::json;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Mutex;
    use tokio_postgres::NoTls;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn uniq(prefix: &str) -> String {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        format!("{prefix}{n:0>4}x{}", std::process::id())
    }

    struct FixedClock(DateTime<Utc>);
    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    struct ScriptedClient {
        outcomes: Mutex<Vec<Result<(), LabelerCallError>>>,
        delivered: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl LabelerXrpcClient for ScriptedClient {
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
            _: crate::space_remote::SpaceCreateRecord,
        ) -> Result<crate::space_remote::CreateRecordOutput, LabelerCallError> {
            Err(LabelerCallError::Permanent("unused".to_owned()))
        }
        async fn space_put_record(
            &self,
            _: &Did,
            req: SpacePutRecord,
        ) -> Result<crate::space_remote::CreateRecordOutput, LabelerCallError> {
            let next = self
                .outcomes
                .lock()
                .map_err(|_| LabelerCallError::Permanent("poisoned".to_owned()))?
                .drain(..1)
                .next()
                .unwrap_or(Ok(()));
            match next {
                Ok(()) => {
                    self.delivered
                        .lock()
                        .map_err(|_| LabelerCallError::Permanent("poisoned".to_owned()))?
                        .push(req.rkey);
                    Ok(crate::space_remote::CreateRecordOutput {
                        uri: "at://ok".to_owned(),
                        cid: "bafy".to_owned(),
                    })
                }
                Err(e) => Err(e),
            }
        }
        async fn space_delete_record(
            &self,
            _: &Did,
            _: SpaceDeleteRecord,
        ) -> Result<(), LabelerCallError> {
            Ok(())
        }
        async fn space_get_record(
            &self,
            _: &Did,
            _: crate::space_remote::SpaceGetRecord,
        ) -> Result<Option<Value>, LabelerCallError> {
            Ok(None)
        }
        async fn space_get_blob(
            &self,
            _: &Did,
            _: crate::space_remote::SpaceGetBlob,
        ) -> Result<Option<crate::space_remote::SpaceBlob>, LabelerCallError> {
            Ok(None)
        }
    }

    fn pool() -> Result<Pool, Box<dyn std::error::Error>> {
        let mut cfg = Config::new();
        cfg.url = Some(crate::config::test_database_url()?);
        Ok(cfg.create_pool(Some(Runtime::Tokio1), NoTls)?)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture row builder matching space_label_outbox columns"
    )]
    async fn insert_item(
        client: &deadpool_postgres::Object,
        tenant: &str,
        subject_key: &str,
        rkey: &str,
        status: &str,
        attempts: i32,
        now: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Result<i64, tokio_postgres::Error> {
        let payload = json!({
            "space": "at:space/did:plc:auth/app.bsky.feed.post/s1",
            "collection": "com.atproto.label.record",
            "rkey": rkey,
            "record": { "$type": "com.atproto.label.record" },
        });
        let row = client
            .query_one(
                r#"INSERT INTO rsky_mod.space_label_outbox
(tenant_did, space_uri, subject_key, val, rkey, op, payload_json, status, attempts, next_attempt_at, created_at, updated_at)
VALUES ($1, 'at:space/did:plc:auth/app.bsky.feed.post/s1', $2, 'spam', $3, $4, $5, $6, $7, $8, $8, $9)
RETURNING id"#,
                &[&tenant, &subject_key, &rkey, &OUTBOX_OP_PUT, &payload, &status, &attempts, &now, &updated_at],
            )
            .await?;
        Ok(row.get(0))
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_outbox_reclaim_stale_in_flight_reclaims_stale_and_keeps_fresh() -> TestResult {
        let pool = pool()?;
        let pg = pool.get().await?;
        let now = DateTime::from_timestamp(1_800_000_000, 0).ok_or("ts")?;
        let stale_at = now - ChronoDuration::seconds(600);
        let fresh_at = now - ChronoDuration::seconds(30);
        let lease_cutoff = now - ChronoDuration::seconds(300);
        let tenant = format!("did:plc:{}", uniq("obxrec"));

        let stale_id = insert_item(
            &pg,
            &tenant,
            "subj-stale",
            "rk-stale",
            STATUS_IN_FLIGHT,
            1,
            now,
            stale_at,
        )
        .await?;
        let fresh_id = insert_item(
            &pg,
            &tenant,
            "subj-fresh",
            "rk-fresh",
            STATUS_IN_FLIGHT,
            1,
            now,
            fresh_at,
        )
        .await?;

        pg.execute(
            SQL_RECLAIM_STALE_IN_FLIGHT,
            &[&now, &lease_cutoff, &Some(vec![tenant])],
        )
        .await?;

        let stale_status: String = pg
            .query_one(
                "SELECT status FROM rsky_mod.space_label_outbox WHERE id = $1",
                &[&stale_id],
            )
            .await?
            .get(0);
        let fresh_status: String = pg
            .query_one(
                "SELECT status FROM rsky_mod.space_label_outbox WHERE id = $1",
                &[&fresh_id],
            )
            .await?
            .get(0);
        assert_eq!(stale_status, STATUS_PENDING);
        assert_eq!(fresh_status, STATUS_IN_FLIGHT);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_outbox_dead_letters_after_max_attempts_and_unblocks_next_subject_item() -> TestResult
    {
        let pool = pool()?;
        let pg = pool.get().await?;
        let now = DateTime::from_timestamp(1_800_000_000, 0).ok_or("ts")?;

        for (tag, err) in [
            (
                "trans",
                LabelerCallError::Transient("upstream 503".to_owned()),
            ),
            ("sess", LabelerCallError::SessionInvalid),
        ] {
            let tenant = format!("did:plc:{}", uniq(tag));
            let subj = format!("subj-{tag}");
            let first_id =
                insert_item(&pg, &tenant, &subj, "rk-1", STATUS_PENDING, 1, now, now).await?;
            let second_id =
                insert_item(&pg, &tenant, &subj, "rk-2", STATUS_PENDING, 0, now, now).await?;

            let client = Arc::new(ScriptedClient {
                outcomes: Mutex::new(vec![Err(err), Ok(())]),
                delivered: Mutex::new(Vec::new()),
            });
            let worker = SpaceLabelOutboxWorker::new(
                pool.clone(),
                client.clone(),
                Arc::new(FixedClock(now)),
                Arc::new(Notify::new()),
                OutboxWorkerConfig {
                    max_attempts: 2,
                    tenant_dids: Some(vec![tenant.clone()]),
                    ..OutboxWorkerConfig::default()
                },
            );

            // First drain claims only head-of-line (rk-1), hits max_attempts=2 -> failed_permanent.
            assert_eq!(worker.drain_once().await?, 1);
            let s1: String = pg
                .query_one(
                    "SELECT status FROM rsky_mod.space_label_outbox WHERE id = $1",
                    &[&first_id],
                )
                .await?
                .get(0);
            let s2_mid: String = pg
                .query_one(
                    "SELECT status FROM rsky_mod.space_label_outbox WHERE id = $1",
                    &[&second_id],
                )
                .await?
                .get(0);
            assert_eq!(s1, STATUS_FAILED_PERMANENT, "{tag}");
            assert_eq!(s2_mid, STATUS_PENDING, "{tag}");
            assert_eq!(
                OutboxMetrics::get(&worker.metrics().failed_permanent_total),
                1
            );

            // Second drain is unblocked and delivers rk-2.
            assert_eq!(worker.drain_once().await?, 1);
            let s2_after: String = pg
                .query_one(
                    "SELECT status FROM rsky_mod.space_label_outbox WHERE id = $1",
                    &[&second_id],
                )
                .await?
                .get(0);
            assert_eq!(s2_after, STATUS_DELIVERED, "{tag}");
            let delivered = client.delivered.lock().map_err(|_| "poisoned")?.clone();
            assert_eq!(delivered, vec!["rk-2".to_owned()]);
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_outbox_tenant_dids_isolation() -> TestResult {
        let pool = pool()?;
        let pg = pool.get().await?;
        let now = DateTime::from_timestamp(1_800_000_000, 0).ok_or("ts")?;
        let tenant_a = format!("did:plc:{}", uniq("obxa"));
        let tenant_b = format!("did:plc:{}", uniq("obxb"));
        let id_a = insert_item(
            &pg,
            &tenant_a,
            "subj-a",
            "rk-a",
            STATUS_PENDING,
            0,
            now,
            now,
        )
        .await?;
        let id_b = insert_item(
            &pg,
            &tenant_b,
            "subj-b",
            "rk-b",
            STATUS_PENDING,
            0,
            now,
            now,
        )
        .await?;

        let client = Arc::new(ScriptedClient {
            outcomes: Mutex::new(vec![Ok(())]),
            delivered: Mutex::new(Vec::new()),
        });
        let worker = SpaceLabelOutboxWorker::new(
            pool,
            client.clone(),
            Arc::new(FixedClock(now)),
            Arc::new(Notify::new()),
            OutboxWorkerConfig {
                tenant_dids: Some(vec![tenant_a]),
                ..OutboxWorkerConfig::default()
            },
        );
        assert_eq!(worker.drain_once().await?, 1);
        let sa: String = pg
            .query_one(
                "SELECT status FROM rsky_mod.space_label_outbox WHERE id = $1",
                &[&id_a],
            )
            .await?
            .get(0);
        let sb: String = pg
            .query_one(
                "SELECT status FROM rsky_mod.space_label_outbox WHERE id = $1",
                &[&id_b],
            )
            .await?
            .get(0);
        assert_eq!(sa, STATUS_DELIVERED);
        assert_eq!(sb, STATUS_PENDING);
        let delivered = client.delivered.lock().map_err(|_| "poisoned")?.clone();
        assert_eq!(delivered, vec!["rk-a".to_owned()]);
        Ok(())
    }
}
