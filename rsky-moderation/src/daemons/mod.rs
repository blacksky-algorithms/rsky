use crate::clock::Clock;
use async_trait::async_trait;
use rsky_identity::safe_fetch::{FetchError, SafeClient};
use rsky_moderation_core::ModError;
use rsky_oauth::service_jwt::{create_service_jwt, ServiceJwtError, ServiceJwtPayload};
use serde_json::{json, Value};
use std::fmt;
use std::sync::Arc;

pub const LEADER_LOCK_EVENT_PUSHER: i64 = 7_239_501;
pub const LEADER_LOCK_EVENT_REVERSER: i64 = 7_239_502;
pub const LEADER_LOCK_STRIKE_EXPIRY: i64 = 7_239_503;
pub const LEADER_LOCK_MV_REFRESHER: i64 = 7_239_504;
pub const LEADER_LOCK_QUEUE_ROUTER: i64 = 7_239_505;

pub const LXM_UPDATE_SUBJECT_STATUS: &str = "com.atproto.admin.updateSubjectStatus";
pub const LXM_SEND_EMAIL: &str = "com.atproto.admin.sendEmail";
pub const MOD_EVENT_EMAIL: &str = "tools.ozone.moderation.defs#modEventEmail";
const SERVICE_JWT_TTL_SECS: i64 = 60;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[async_trait]
pub trait PdsPushClient: Send + Sync {
    /// `Err(ModError::Unavailable)` means "rate limited, retry later without counting an attempt".
    async fn update_subject_status(
        &self,
        did: &str,
        takedown_ref: Option<&str>,
    ) -> Result<(), ModError>;

    /// Pushes a `com.atproto.admin.defs#repoBlobRef` takedown or reversal.
    async fn update_blob_status(
        &self,
        did: &str,
        cid: &str,
        takedown_ref: Option<&str>,
    ) -> Result<(), ModError>;

    /// Pushes a `com.atproto.repo.strongRef` takedown or reversal.
    async fn update_record_status(
        &self,
        uri: &str,
        cid: &str,
        takedown_ref: Option<&str>,
    ) -> Result<(), ModError>;
}

#[async_trait]
pub trait EmailSender: Send + Sync {
    async fn send_email(
        &self,
        recipient_did: &str,
        subject: &str,
        content: &str,
    ) -> Result<(), ModError>;
}

pub fn update_subject_status_body(did: &str, takedown_ref: Option<&str>) -> Value {
    let mut takedown = serde_json::Map::new();
    takedown.insert("applied".to_owned(), Value::Bool(takedown_ref.is_some()));
    if let Some(r) = takedown_ref {
        takedown.insert("ref".to_owned(), Value::String(r.to_owned()));
    }
    json!({
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
        "takedown": Value::Object(takedown),
    })
}

pub fn update_blob_status_body(did: &str, cid: &str, takedown_ref: Option<&str>) -> Value {
    let mut takedown = serde_json::Map::new();
    takedown.insert("applied".to_owned(), Value::Bool(takedown_ref.is_some()));
    if let Some(r) = takedown_ref {
        takedown.insert("ref".to_owned(), Value::String(r.to_owned()));
    }
    json!({
        "subject": {
            "$type": "com.atproto.admin.defs#repoBlobRef",
            "did": did,
            "cid": cid,
        },
        "takedown": Value::Object(takedown),
    })
}

pub fn update_record_status_body(uri: &str, cid: &str, takedown_ref: Option<&str>) -> Value {
    let mut takedown = serde_json::Map::new();
    takedown.insert("applied".to_owned(), Value::Bool(takedown_ref.is_some()));
    if let Some(r) = takedown_ref {
        takedown.insert("ref".to_owned(), Value::String(r.to_owned()));
    }
    json!({
        "subject": {
            "$type": "com.atproto.repo.strongRef",
            "uri": uri,
            "cid": cid,
        },
        "takedown": Value::Object(takedown),
    })
}

pub fn send_email_body(
    recipient_did: &str,
    subject: &str,
    content: &str,
    sender_did: &str,
) -> Value {
    json!({
        "subject": subject,
        "content": content,
        "recipientDid": recipient_did,
        "senderDid": sender_did,
    })
}

/// Maps an `updateSubjectStatus` response the way upstream's event pusher does: an account the
/// service no longer has counts as delivered, and 429 defers without spending an attempt.
pub fn classify_push_response(status: u16, body: &Value) -> Result<(), ModError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let error = body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let message = body
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if status == 400
        && (error == "NotFound"
            || (error == "InvalidRequest" && message == "Could not find account"))
    {
        return Ok(());
    }
    if status == 429 {
        return Err(ModError::Unavailable("rate limited".to_owned()));
    }
    if matches!(status, 400 | 404 | 422) {
        return Err(ModError::InvalidRequest(format!(
            "subject status push failed with {status}: {error} {message}"
        )));
    }
    Err(ModError::Internal(format!(
        "subject status push failed with {status}: {error} {message}"
    )))
}

/// Sends a `modEventEmail` before the event's transaction and records the outcome on the event,
/// so a delivery failure is logged rather than failing the whole event.
pub async fn dispatch_mod_event_email(
    sender: &dyn EmailSender,
    subject_did: Option<&str>,
    event: &mut Value,
) -> Result<(), ModError> {
    if event.get("$type").and_then(Value::as_str) != Some(MOD_EVENT_EMAIL) {
        return Ok(());
    }
    let Some(content) = event
        .get("content")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
        .map(ToOwned::to_owned)
    else {
        return Ok(());
    };
    let did = subject_did.ok_or_else(|| {
        ModError::InvalidRequest("Email can only be sent to a repo subject".to_owned())
    })?;
    let subject_line = event
        .get("subjectLine")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let delivered = match sender.send_email(did, &subject_line, &content).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e, "failed to send mod event email");
            false
        }
    };
    if let Some(obj) = event.as_object_mut() {
        obj.insert("isDelivered".to_owned(), Value::Bool(delivered));
    }
    Ok(())
}

#[derive(Clone)]
pub struct XrpcServiceTarget {
    pub url: String,
    pub did: String,
}

#[derive(Clone)]
struct ServiceCaller {
    client: SafeClient,
    target: XrpcServiceTarget,
    issuer_did: String,
    signing_key_hex: String,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for ServiceCaller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceCaller")
            .field("url", &self.target.url)
            .field("did", &self.target.did)
            .field("issuer_did", &self.issuer_did)
            .field("signing_key_hex", &"[REDACTED]")
            .finish()
    }
}

fn fetch_err(e: FetchError) -> ModError {
    ModError::Internal(format!("service request failed: {e}"))
}

pub(crate) fn bare_did(did: &str) -> &str {
    did.split_once('#').map_or(did, |(base, _)| base)
}

pub(crate) fn labeler_service_jwt_issuer(did: &str) -> String {
    if did.contains('#') {
        did.to_owned()
    } else {
        format!("{did}#atproto_labeler")
    }
}

pub(crate) fn sign_service_jwt(
    signing_key_hex: &str,
    issuer_did: &str,
    audience_did: &str,
    lxm: &str,
    now_unix_secs: i64,
) -> Result<String, ModError> {
    let key = rsky_common::sign::secret_key_from_hex(signing_key_hex)
        .map_err(|_| ModError::Internal("invalid labeler signing key".to_owned()))?;
    let payload = ServiceJwtPayload {
        iss: labeler_service_jwt_issuer(issuer_did),
        aud: audience_did.to_owned(),
        exp: now_unix_secs + SERVICE_JWT_TTL_SECS,
        iat: Some(now_unix_secs),
        lxm: Some(lxm.to_owned()),
        jti: None,
    };
    create_service_jwt(&payload, "ES256K", |bytes| {
        rsky_common::sign::sign_sha256_bytes(bytes, &key)
            .map(|s| s.to_vec())
            .map_err(|_| ServiceJwtError::BadJwt)
    })
    .map_err(|e| ModError::Internal(format!("service jwt signing failed: {e}")))
}

impl ServiceCaller {
    fn service_jwt(&self, lxm: &str) -> Result<String, ModError> {
        sign_service_jwt(
            &self.signing_key_hex,
            &self.issuer_did,
            &self.target.did,
            lxm,
            self.clock.now_unix_secs(),
        )
    }

    async fn post(&self, lxm: &str, body: &Value) -> Result<(u16, Value), ModError> {
        let url = format!("{}/xrpc/{lxm}", self.target.url.trim_end_matches('/'));
        let url = self.client.checked(&url).map_err(fetch_err)?;
        let bytes = serde_json::to_vec(body).map_err(|e| ModError::Internal(e.to_string()))?;
        let req = self
            .client
            .transport()
            .post(url)
            .header(
                "authorization",
                format!("Bearer {}", self.service_jwt(lxm)?),
            )
            .header("content-type", "application/json")
            .body(bytes)
            .build()
            .map_err(|e| fetch_err(FetchError::from(e)))?;
        let resp = self.client.send(req).await.map_err(fetch_err)?;
        let (status, raw) = SafeClient::read_bounded(resp, MAX_RESPONSE_BYTES)
            .await
            .map_err(fetch_err)?;
        let parsed = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        Ok((status.as_u16(), parsed))
    }
}

/// Pushes takedown state to a PDS or AppView with a labeler-signed service JWT.
#[derive(Debug, Clone)]
pub struct SafePdsPushClient {
    caller: ServiceCaller,
}

impl SafePdsPushClient {
    pub fn new(
        client: SafeClient,
        target: XrpcServiceTarget,
        issuer_did: String,
        signing_key_hex: String,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            caller: ServiceCaller {
                client,
                target,
                issuer_did,
                signing_key_hex,
                clock,
            },
        }
    }
}

#[async_trait]
impl PdsPushClient for SafePdsPushClient {
    async fn update_subject_status(
        &self,
        did: &str,
        takedown_ref: Option<&str>,
    ) -> Result<(), ModError> {
        let (status, body) = self
            .caller
            .post(
                LXM_UPDATE_SUBJECT_STATUS,
                &update_subject_status_body(did, takedown_ref),
            )
            .await?;
        classify_push_response(status, &body)
    }

    async fn update_blob_status(
        &self,
        did: &str,
        cid: &str,
        takedown_ref: Option<&str>,
    ) -> Result<(), ModError> {
        let (status, body) = self
            .caller
            .post(
                LXM_UPDATE_SUBJECT_STATUS,
                &update_blob_status_body(did, cid, takedown_ref),
            )
            .await?;
        classify_push_response(status, &body)
    }

    async fn update_record_status(
        &self,
        uri: &str,
        cid: &str,
        takedown_ref: Option<&str>,
    ) -> Result<(), ModError> {
        let (status, body) = self
            .caller
            .post(
                LXM_UPDATE_SUBJECT_STATUS,
                &update_record_status_body(uri, cid, takedown_ref),
            )
            .await?;
        classify_push_response(status, &body)
    }
}

/// Delivers moderator email through a configured PDS's `com.atproto.admin.sendEmail`.
#[derive(Debug, Clone)]
pub struct PdsEmailSender {
    caller: ServiceCaller,
}

impl PdsEmailSender {
    pub fn new(
        client: SafeClient,
        target: XrpcServiceTarget,
        issuer_did: String,
        signing_key_hex: String,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            caller: ServiceCaller {
                client,
                target,
                issuer_did,
                signing_key_hex,
                clock,
            },
        }
    }
}

#[async_trait]
impl EmailSender for PdsEmailSender {
    async fn send_email(
        &self,
        recipient_did: &str,
        subject: &str,
        content: &str,
    ) -> Result<(), ModError> {
        let body = send_email_body(
            recipient_did,
            subject,
            content,
            bare_did(&self.caller.issuer_did),
        );
        let (status, resp) = self.caller.post(LXM_SEND_EMAIL, &body).await?;
        if !(200..300).contains(&status) {
            return Err(ModError::Unavailable(format!(
                "sendEmail failed with {status}"
            )));
        }
        if resp.get("sent").and_then(Value::as_bool) != Some(true) {
            return Err(ModError::InvalidRequest(
                "Email was accepted but not sent".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonRun<T> {
    Skipped,
    Ran(T),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PushReport {
    pub confirmed: usize,
    pub failed: usize,
    pub deferred: usize,
}

#[cfg(any(feature = "postgres", test))]
fn log_space_reversal_invalid_row(status_id: i64, tenant_did: &str, err: &ModError) {
    tracing::error!(
        status_id,
        tenant_did = %tenant_did,
        error_class = err.xrpc_error_name(),
        "scheduled space reversal skipped invalid row"
    );
}

#[cfg(any(feature = "postgres", test))]
fn log_space_reversal_failure(status_id: i64, tenant_did: &str, action: &str, err: &ModError) {
    tracing::error!(
        status_id,
        tenant_did = %tenant_did,
        action = action,
        error_class = err.xrpc_error_name(),
        "scheduled space reversal failed"
    );
}

#[cfg(feature = "postgres")]
pub use runner::{spawn_daemons, DaemonRunner};

#[cfg(any(feature = "postgres", test))]
fn log_push_exhausted(
    push_kind: &'static str,
    id: i32,
    event_type: &str,
    subject_did: &str,
    attempts: i32,
    max_attempts: i32,
    err: &ModError,
) {
    tracing::error!(
        push_kind,
        id,
        event_type,
        subject_did,
        attempts,
        max_attempts,
        error = %err,
        "push event exhausted max_attempts; operator intervention required"
    );
}

#[cfg(feature = "postgres")]
mod runner {
    use super::{DaemonRun, PdsPushClient, PushReport};
    use super::{
        LEADER_LOCK_EVENT_PUSHER, LEADER_LOCK_EVENT_REVERSER, LEADER_LOCK_MV_REFRESHER,
        LEADER_LOCK_QUEUE_ROUTER, LEADER_LOCK_STRIKE_EXPIRY,
    };
    use crate::config::DaemonConfig;
    use crate::host::OzoneHost;
    use crate::store::ozone_pg::daemons as sql;
    use crate::store::ozone_pg::{pg_err, OzonePgStore};
    use crate::store::ModerationStorage;
    use rsky_moderation_core::command::EmitEventCmd;
    use rsky_moderation_core::{Did, ModError, ModSubject};
    use serde_json::{json, Value};
    use std::future::Future;
    use std::sync::Arc;

    const RETRY_INTERVAL_SECS: i64 = 30;
    const REVERSAL_BATCH: i64 = 500;
    const QUEUE_ROUTER_BATCH: i64 = 100;
    const REVERSAL_COMMENT: &str = "[SCHEDULED_REVERSAL] Reverting action as originally scheduled";
    const TAG_REVERSAL_COMMENT: &str =
        "[SCHEDULED_REVERSAL] Reverting temporary tags as originally scheduled";

    pub struct DaemonRunner {
        config: DaemonConfig,
        host: Arc<OzoneHost>,
        ozone: Arc<OzonePgStore>,
        pds: Option<Arc<dyn PdsPushClient>>,
        appview: Option<Arc<dyn PdsPushClient>>,
    }

    impl DaemonRunner {
        pub fn new(config: DaemonConfig, host: Arc<OzoneHost>) -> Result<Self, ModError> {
            let ozone = match host.storage() {
                ModerationStorage::Postgres { ozone, .. } => ozone.clone(),
                ModerationStorage::InMemoryStub => {
                    return Err(ModError::Unavailable(
                        "daemons require postgres storage".to_owned(),
                    ))
                }
            };
            Ok(Self {
                config,
                host,
                ozone,
                pds: None,
                appview: None,
            })
        }

        pub fn with_pds_push(mut self, client: Arc<dyn PdsPushClient>) -> Self {
            self.pds = Some(client);
            self
        }

        pub fn with_appview_push(mut self, client: Arc<dyn PdsPushClient>) -> Self {
            self.appview = Some(client);
            self
        }

        pub fn config(&self) -> &DaemonConfig {
            &self.config
        }

        async fn as_leader<T, F>(&self, lock_key: i64, work: F) -> Result<DaemonRun<T>, ModError>
        where
            F: Future<Output = Result<T, ModError>>,
        {
            struct LeaderLockGuard(Option<deadpool_postgres::Object>);
            impl Drop for LeaderLockGuard {
                fn drop(&mut self) {
                    if let Some(conn) = self.0.take() {
                        // Evict & close the session on cancellation/panic so the session-level
                        // advisory lock is never returned locked to the connection pool.
                        drop(deadpool_postgres::Object::take(conn));
                    }
                }
            }

            let conn = self.ozone.client().await?;
            if !sql::try_acquire_leader_lock(&**conn, lock_key).await? {
                return Ok(DaemonRun::Skipped);
            }
            let mut guard = LeaderLockGuard(Some(conn));
            let result = work.await;
            if let Some(conn) = guard.0.take() {
                if !matches!(sql::release_leader_lock(&**conn, lock_key).await, Ok(true)) {
                    drop(deadpool_postgres::Object::take(conn));
                }
            }
            result.map(DaemonRun::Ran)
        }

        pub async fn run_once(&self) -> Result<(), ModError> {
            self.run_event_pusher_once().await?;
            self.run_event_reverser_once().await?;
            self.run_strike_expiry_once().await?;
            self.run_queue_router_once().await?;
            self.run_mv_refresher_once().await?;
            Ok(())
        }

        pub async fn run_event_pusher_once(&self) -> Result<DaemonRun<PushReport>, ModError> {
            self.as_leader(LEADER_LOCK_EVENT_PUSHER, self.push_all_events())
                .await
        }

        pub async fn run_event_reverser_once(&self) -> Result<DaemonRun<usize>, ModError> {
            self.as_leader(LEADER_LOCK_EVENT_REVERSER, self.reverse_due_actions())
                .await
        }

        pub async fn run_strike_expiry_once(&self) -> Result<DaemonRun<u64>, ModError> {
            self.as_leader(LEADER_LOCK_STRIKE_EXPIRY, async {
                let now = self.host.clock().now_iso_ms();
                let mut client = self.ozone.client().await?;
                let tx = client.transaction().await.map_err(pg_err)?;
                let n = sql::expire_strikes(&*tx, &now).await?;
                tx.commit().await.map_err(pg_err)?;
                Ok(n)
            })
            .await
        }

        pub async fn run_mv_refresher_once(&self) -> Result<DaemonRun<usize>, ModError> {
            self.as_leader(LEADER_LOCK_MV_REFRESHER, async {
                sql::refresh_stats_materialized_views(self.ozone.pool()).await
            })
            .await
        }

        pub async fn run_queue_router_once(&self) -> Result<DaemonRun<u64>, ModError> {
            self.as_leader(LEADER_LOCK_QUEUE_ROUTER, async {
                let now = self.host.clock().now_iso_ms();
                let mut client = self.ozone.client().await?;
                let tx = client.transaction().await.map_err(pg_err)?;
                let n = sql::advance_queue_router_cursor(&*tx, &now, QUEUE_ROUTER_BATCH).await?;
                tx.commit().await.map_err(pg_err)?;
                Ok(n)
            })
            .await
        }

        fn configured_push_event_types(&self) -> Vec<&'static str> {
            let mut types = Vec::with_capacity(2);
            if self.pds.is_some() {
                types.push("pds_takedown");
            }
            if self.appview.is_some() {
                types.push("appview_takedown");
            }
            types
        }

        async fn push_all_events(&self) -> Result<PushReport, ModError> {
            let repo = self.push_repo_events().await?;
            let blob = self.push_blob_events().await?;
            Ok(PushReport {
                confirmed: repo.confirmed + blob.confirmed,
                failed: repo.failed + blob.failed,
                deferred: repo.deferred + blob.deferred,
            })
        }

        async fn push_repo_events(&self) -> Result<PushReport, ModError> {
            let mut report = PushReport::default();
            let event_types = self.configured_push_event_types();
            if event_types.is_empty() {
                return Ok(report);
            }
            let retry_before =
                self.host.clock().now() - chrono::Duration::seconds(RETRY_INTERVAL_SECS);
            // EventPusher is serialized by LEADER_LOCK_EVENT_PUSHER, so we never hold an open
            // Postgres transaction or pool connection across outbound HTTP calls.
            // Claim per target so a 429 or backlog on one service never starves another.
            for event_type in event_types {
                let target = match event_type {
                    "pds_takedown" => self.pds.as_ref(),
                    "appview_takedown" => self.appview.as_ref(),
                    _ => None,
                };
                let Some(target) = target else {
                    continue;
                };
                let pending = {
                    let client = self.ozone.client().await?;
                    sql::claim_pending_repo_push_events(
                        &**client,
                        0,
                        retry_before,
                        50,
                        &[event_type],
                    )
                    .await?
                };
                for evt in pending {
                    match target
                        .update_subject_status(&evt.subject_did, evt.takedown_ref.as_deref())
                        .await
                    {
                        Ok(()) => {
                            let client = self.ozone.client().await?;
                            if sql::mark_repo_push_confirmed(
                                &**client,
                                evt.id,
                                evt.takedown_ref.as_deref(),
                                evt.attempts,
                                self.host.clock().now(),
                            )
                            .await?
                            {
                                report.confirmed += 1;
                            }
                        }
                        Err(ModError::Unavailable(_)) => {
                            report.deferred += 1;
                            break;
                        }
                        Err(e) => {
                            tracing::warn!(id = evt.id, error = %e, "failed to push out event");
                            let client = self.ozone.client().await?;
                            if sql::mark_repo_push_failed(
                                &**client,
                                evt.id,
                                evt.takedown_ref.as_deref(),
                                evt.attempts,
                                self.host.clock().now(),
                            )
                            .await?
                            {
                                report.failed += 1;
                                let next_attempts = evt.attempts.saturating_add(1);
                                if next_attempts == sql::PUSH_MAX_ATTEMPTS {
                                    super::log_push_exhausted(
                                        "repo",
                                        evt.id,
                                        &evt.event_type,
                                        &evt.subject_did,
                                        next_attempts,
                                        sql::PUSH_MAX_ATTEMPTS,
                                        &e,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Ok(report)
        }

        async fn push_blob_events(&self) -> Result<PushReport, ModError> {
            let mut report = PushReport::default();
            let event_types = self.configured_push_event_types();
            if event_types.is_empty() {
                return Ok(report);
            }
            let retry_before =
                self.host.clock().now() - chrono::Duration::seconds(RETRY_INTERVAL_SECS);
            for event_type in event_types {
                let target = match event_type {
                    "pds_takedown" => self.pds.as_ref(),
                    "appview_takedown" => self.appview.as_ref(),
                    _ => None,
                };
                let Some(target) = target else {
                    continue;
                };
                let pending = {
                    let client = self.ozone.client().await?;
                    sql::claim_pending_blob_push_events(
                        &**client,
                        0,
                        retry_before,
                        50,
                        &[event_type],
                    )
                    .await?
                };
                for evt in pending {
                    match target
                        .update_blob_status(
                            &evt.subject_did,
                            &evt.subject_blob_cid,
                            evt.takedown_ref.as_deref(),
                        )
                        .await
                    {
                        Ok(()) => {
                            let client = self.ozone.client().await?;
                            if sql::mark_blob_push_confirmed(
                                &**client,
                                evt.id,
                                evt.takedown_ref.as_deref(),
                                evt.attempts,
                                self.host.clock().now(),
                            )
                            .await?
                            {
                                report.confirmed += 1;
                            }
                        }
                        Err(ModError::Unavailable(_)) => {
                            report.deferred += 1;
                            break;
                        }
                        Err(e) => {
                            tracing::warn!(id = evt.id, error = %e, "failed to push out blob event");
                            let client = self.ozone.client().await?;
                            if sql::mark_blob_push_failed(
                                &**client,
                                evt.id,
                                evt.takedown_ref.as_deref(),
                                evt.attempts,
                                self.host.clock().now(),
                            )
                            .await?
                            {
                                report.failed += 1;
                                let next_attempts = evt.attempts.saturating_add(1);
                                if next_attempts == sql::PUSH_MAX_ATTEMPTS {
                                    super::log_push_exhausted(
                                        "blob",
                                        evt.id,
                                        &evt.event_type,
                                        &evt.subject_did,
                                        next_attempts,
                                        sql::PUSH_MAX_ATTEMPTS,
                                        &e,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Ok(report)
        }

        fn subject_for(subject: &sql::ExpiredSubject) -> Result<(ModSubject, Value), ModError> {
            if subject.record_path.is_empty() {
                let did = Did::parse(subject.did.clone())?;
                let raw = json!({"$type": "com.atproto.admin.defs#repoRef", "did": subject.did});
                return Ok((ModSubject::Account(did), raw));
            }
            let uri = format!("at://{}/{}", subject.did, subject.record_path);
            let cid = subject.record_cid.clone().unwrap_or_default();
            let raw = json!({"$type": "com.atproto.repo.strongRef", "uri": uri, "cid": cid});
            Ok((ModSubject::parse_record_uri(&uri, Some(cid))?, raw))
        }

        async fn emit_reversal_if<P>(
            &self,
            subject: &sql::ExpiredSubject,
            created_by: Option<&str>,
            event: Value,
            subject_blob_cids: Vec<String>,
            precondition: P,
        ) -> Result<bool, ModError>
        where
            P: FnMut(Option<&crate::store::ozone_pg::events::SubjectStatusRow>) -> bool,
        {
            let (subject, raw_subject) = Self::subject_for(subject)?;
            let created_by = created_by
                .and_then(|d| Did::parse(d.to_owned()).ok())
                .unwrap_or_else(|| self.host.tenant().labeler_did.clone());
            self.host
                .execute_system_emit_event_if(
                    EmitEventCmd::new_system_reversal(
                        event,
                        subject,
                        raw_subject,
                        created_by,
                        subject_blob_cids,
                    )?,
                    precondition,
                )
                .await
                .map(|v| v.is_some())
        }

        async fn emit_reversal(
            &self,
            subject: &sql::ExpiredSubject,
            created_by: Option<&str>,
            event: Value,
            subject_blob_cids: Vec<String>,
        ) -> Result<(), ModError> {
            let _ = self
                .emit_reversal_if(subject, created_by, event, subject_blob_cids, |_| true)
                .await?;
            Ok(())
        }

        async fn reverse_due_actions(&self) -> Result<usize, ModError> {
            let now = self.host.clock().now_iso_ms();
            let (suspensions, mutes, tags) = {
                let client = self.ozone.client().await?;
                (
                    sql::find_expired_suspensions(&**client, &now, REVERSAL_BATCH).await?,
                    sql::find_expired_mutes(&**client, &now, REVERSAL_BATCH).await?,
                    sql::find_expired_tags(&**client, &now, REVERSAL_BATCH).await?,
                )
            };
            let mut reverted = 0;
            let mut record = |r: Result<bool, ModError>, what: &str, did: &str| match r {
                Ok(true) => reverted += 1,
                Ok(false) => {}
                Err(e) => tracing::error!(%did, error = %e, "scheduled {what} reversal failed"),
            };
            for s in &suspensions {
                let event = json!({
                    "$type": "tools.ozone.moderation.defs#modEventReverseTakedown",
                    "comment": REVERSAL_COMMENT,
                });
                let blob_cids = if s.record_path.is_empty() {
                    Vec::new()
                } else {
                    s.blob_cids.clone()
                };
                let now_ref = now.as_str();
                let r = self
                    .emit_reversal_if(s, s.last_reviewed_by.as_deref(), event, blob_cids, |cur| {
                        cur.is_some_and(|st| {
                            st.takendown
                                && st.suspend_until.as_deref().is_some_and(|u| u <= now_ref)
                        })
                    })
                    .await;
                record(r, "suspension", &s.did);
            }
            for m in &mutes {
                let event = json!({
                    "$type": "tools.ozone.moderation.defs#modEventUnmute",
                    "comment": REVERSAL_COMMENT,
                });
                let now_ref = now.as_str();
                let r = self
                    .emit_reversal_if(m, m.last_reviewed_by.as_deref(), event, Vec::new(), |cur| {
                        cur.is_some_and(|st| st.mute_until.as_deref().is_some_and(|u| u <= now_ref))
                    })
                    .await;
                record(r, "mute", &m.did);
            }
            for g in &tags {
                let r = async {
                    if !g.tags_to_remove.is_empty() {
                        let subject = sql::ExpiredSubject {
                            did: g.did.clone(),
                            record_path: g.record_path.clone(),
                            record_cid: g.record_cid.clone(),
                            last_reviewed_by: None,
                            blob_cids: Vec::new(),
                        };
                        let event = json!({
                            "$type": "tools.ozone.moderation.defs#modEventTag",
                            "add": [],
                            "remove": g.tags_to_remove,
                            "comment": TAG_REVERSAL_COMMENT,
                        });
                        self.emit_reversal(&subject, Some(&g.created_by), event, Vec::new())
                            .await?;
                    }
                    let client = self.ozone.client().await?;
                    sql::delete_expiring_tags(&**client, &g.ids)
                        .await
                        .map(|_| true)
                }
                .await;
                record(r, "tag", &g.did);
            }
            reverted += self.reverse_due_space_actions(&now).await?;
            Ok(reverted)
        }

        async fn reverse_due_space_actions(&self, now: &str) -> Result<usize, ModError> {
            use crate::store::space_pg::commit_space_transition_opt;
            use rsky_moderation_core::space_sm::{
                append_appview_record_takedown, compute_space_transition, SpaceSubjectType,
            };

            let has_space_table: bool = {
                let client = self.ozone.client().await?;
                client
                    .query_one(
                        "SELECT to_regclass('rsky_mod.space_subject_status') IS NOT NULL",
                        &[],
                    )
                    .await
                    .map_err(pg_err)?
                    .get(0)
            };
            if !has_space_table {
                return Ok(0);
            }
            let tenant_did = self.host.tenant().labeler_did.to_string();
            let due_rows = {
                let client = self.ozone.client().await?;
                client
                    .query(
                        r#"
SELECT id, subject_key, subject_type, space_uri, author_did, record_cid,
       (takendown AND suspend_until IS NOT NULL AND suspend_until COLLATE "C" <= $2) AS rev_suspend,
       (mute_until IS NOT NULL AND mute_until COLLATE "C" <= $2) AS rev_mute
FROM rsky_mod.space_subject_status
WHERE tenant_did = $1
  AND (
    (takendown AND suspend_until IS NOT NULL AND suspend_until COLLATE "C" <= $2)
    OR (mute_until IS NOT NULL AND mute_until COLLATE "C" <= $2)
  )
LIMIT $3
"#,
                        &[&tenant_did, &now, &REVERSAL_BATCH],
                    )
                    .await
                    .map_err(pg_err)?
            };
            let mut reverted = 0;
            for row in &due_rows {
                let id: i64 = row.try_get("id").map_err(pg_err)?;
                let subject_key: String = row.try_get("subject_key").map_err(pg_err)?;
                let subject_type_raw: String = row.try_get("subject_type").map_err(pg_err)?;
                let space_uri: String = row.try_get("space_uri").map_err(pg_err)?;
                let author_did: String = row.try_get("author_did").map_err(pg_err)?;
                let record_cid: Option<String> = row.try_get("record_cid").map_err(pg_err)?;
                let rev_suspend: bool = row.try_get("rev_suspend").map_err(pg_err)?;
                let rev_mute: bool = row.try_get("rev_mute").map_err(pg_err)?;

                let subject_res =
                    SpaceSubjectType::try_from_str(&subject_type_raw).and_then(|st| {
                        ModSubject::from_space_row_parts(
                            st,
                            &space_uri,
                            &subject_key,
                            &author_did,
                            record_cid,
                        )
                    });
                let subject = match subject_res {
                    Ok(s) => s,
                    Err(e) => {
                        super::log_space_reversal_invalid_row(id, &tenant_did, &e);
                        continue;
                    }
                };
                let mut actions: Vec<&str> = Vec::new();
                if rev_suspend {
                    actions.push("tools.ozone.moderation.defs#modEventReverseTakedown");
                }
                if rev_mute {
                    actions.push("tools.ozone.moderation.defs#modEventUnmute");
                }
                for action in actions {
                    let event = json!({
                        "$type": action,
                        "comment": REVERSAL_COMMENT,
                    });
                    let r = commit_space_transition_opt(
                        self.ozone.pool(),
                        &tenant_did,
                        &subject,
                        None,
                        |current| {
                            let still_due = match action {
                                "tools.ozone.moderation.defs#modEventReverseTakedown" => current
                                    .is_some_and(|c| {
                                        c.takendown
                                            && c.suspend_until.as_deref().is_some_and(|t| t <= now)
                                    }),
                                "tools.ozone.moderation.defs#modEventUnmute" => current
                                    .is_some_and(|c| {
                                        c.mute_until.as_deref().is_some_and(|t| t <= now)
                                    }),
                                _ => false,
                            };
                            if !still_due {
                                return Ok(None);
                            }
                            let mut plan = compute_space_transition(
                                current,
                                &tenant_did,
                                &subject,
                                &event,
                                &tenant_did,
                                now,
                            )?;
                            if self.host.tenant().has_appview_push_target() {
                                append_appview_record_takedown(
                                    &mut plan,
                                    &tenant_did,
                                    &subject,
                                    action,
                                )?;
                            }
                            Ok(Some(plan))
                        },
                    )
                    .await;
                    match r {
                        Ok(Some(_)) => reverted += 1,
                        Ok(None) => {}
                        Err(e) => {
                            super::log_space_reversal_failure(id, &tenant_did, action, &e);
                        }
                    }
                }
            }
            Ok(reverted)
        }
    }

    pub(super) async fn wait_next_tick(
        ticker: &mut tokio::time::Interval,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
    ) -> bool {
        loop {
            if *shutdown.borrow() {
                return false;
            }
            tokio::select! {
                res = shutdown.changed() => {
                    match res {
                        Ok(()) => {
                            if *shutdown.borrow() {
                                return false;
                            }
                        }
                        Err(_) => return false,
                    }
                }
                _ = ticker.tick() => {
                    return !*shutdown.borrow();
                }
            }
        }
    }

    pub(super) fn spawn_periodic<F, Fut>(
        name: &'static str,
        interval_ms: u64,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
        mut tick_fn: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), ModError>> + Send,
    {
        let period = std::time::Duration::from_millis(interval_ms.max(50));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            while wait_next_tick(&mut ticker, &mut shutdown).await {
                if let Err(e) = tick_fn().await {
                    tracing::warn!(daemon = name, error = %e, "daemon tick failed");
                }
            }
        })
    }

    pub fn spawn_daemons(
        runner: Arc<DaemonRunner>,
        config: DaemonConfig,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        if !config.enable_daemons {
            return Vec::new();
        }
        let r1 = Arc::clone(&runner);
        let r2 = Arc::clone(&runner);
        let r3 = Arc::clone(&runner);
        let r4 = Arc::clone(&runner);
        let r5 = Arc::clone(&runner);
        vec![
            spawn_periodic(
                "event_pusher",
                config.event_pusher_interval_ms,
                shutdown.clone(),
                move || {
                    let r = Arc::clone(&r1);
                    async move { r.run_event_pusher_once().await.map(|_| ()) }
                },
            ),
            spawn_periodic(
                "event_reverser",
                config.event_reverser_interval_ms,
                shutdown.clone(),
                move || {
                    let r = Arc::clone(&r2);
                    async move { r.run_event_reverser_once().await.map(|_| ()) }
                },
            ),
            spawn_periodic(
                "strike_expiry",
                config.strike_expiry_interval_ms,
                shutdown.clone(),
                move || {
                    let r = Arc::clone(&r3);
                    async move { r.run_strike_expiry_once().await.map(|_| ()) }
                },
            ),
            spawn_periodic(
                "mv_refresher",
                config.mv_refresher_interval_ms,
                shutdown.clone(),
                move || {
                    let r = Arc::clone(&r4);
                    async move { r.run_mv_refresher_once().await.map(|_| ()) }
                },
            ),
            spawn_periodic(
                "queue_router",
                config.queue_router_interval_ms,
                shutdown,
                move || {
                    let r = Arc::clone(&r5);
                    async move { r.run_queue_router_once().await.map(|_| ()) }
                },
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "postgres")]
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn spawn_periodic_exits_when_shutdown_sender_is_dropped() {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = super::runner::spawn_periodic("test_drop", 60_000, rx, || async { Ok(()) });
        tokio::task::yield_now().await;
        drop(tx);
        let joined = tokio::time::timeout(std::time::Duration::from_millis(500), handle).await;
        assert!(
            joined.is_ok(),
            "spawn_periodic must exit cleanly when shutdown sender is dropped"
        );
    }

    #[test]
    fn push_exhausted_emits_structured_error_log() {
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
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &Event<'_>) {
                let mut collector = FieldCollector::default();
                event.record(&mut collector);
                if let Ok(mut guard) = self.events.lock() {
                    guard.push((*event.metadata().level(), collector.0));
                }
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }

        let sub = Arc::new(CaptureSubscriber::default());
        let err = ModError::Internal("upstream 500".to_owned());
        tracing::subscriber::with_default(Arc::clone(&sub), || {
            log_push_exhausted(
                "repo",
                42,
                "pds_takedown",
                "did:plc:exhausted000000000000001",
                10,
                10,
                &err,
            );
        });
        let events = sub.events.lock().expect("lock");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, Level::ERROR);
        let rendered = format!("{:?}", events[0].1);
        assert!(rendered.contains("pds_takedown"));
        assert!(rendered.contains("attempts"));
        assert!(rendered.contains("max_attempts"));
    }

    #[test]
    fn space_reversal_logs_redact_private_space_identifiers_and_raw_errors() {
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
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &Event<'_>) {
                let mut collector = FieldCollector::default();
                event.record(&mut collector);
                if let Ok(mut guard) = self.events.lock() {
                    guard.push((*event.metadata().level(), collector.0));
                }
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }

        let leaked_err = ModError::Internal(
            "postgres detail: at:space/did:plc:secretspace00000000001/app.example.space/private/did:plc:secretauthor0000000001/app.bsky.feed.post/1 https://internal-pds.secret.local".to_owned(),
        );
        let sub = Arc::new(CaptureSubscriber::default());
        tracing::subscriber::with_default(Arc::clone(&sub), || {
            log_space_reversal_invalid_row(101, "did:plc:labeler000000000000001", &leaked_err);
            log_space_reversal_failure(
                102,
                "did:plc:labeler000000000000001",
                "tools.ozone.moderation.defs#modEventUnmute",
                &leaked_err,
            );
        });
        let events = sub.events.lock().expect("lock");
        assert_eq!(events.len(), 2);
        for (level, fields) in events.iter() {
            assert_eq!(*level, Level::ERROR);
            let rendered = format!("{fields:?}");
            assert!(rendered.contains("status_id"));
            assert!(rendered.contains("tenant_did"));
            assert!(rendered.contains("error_class"));
            for forbidden in [
                "at:space/",
                "subject_key",
                "space_uri",
                "author_did",
                "secretspace",
                "secretauthor",
                "internal-pds.secret.local",
            ] {
                assert!(
                    !rendered.contains(forbidden),
                    "leaked `{forbidden}` in {rendered}"
                );
            }
        }
    }

    #[test]
    fn push_body_matches_update_subject_status_input() {
        assert_eq!(
            update_subject_status_body("did:plc:a", Some("BSKY-TAKEDOWN-1")),
            json!({
                "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:a"},
                "takedown": {"applied": true, "ref": "BSKY-TAKEDOWN-1"},
            })
        );
        assert_eq!(
            update_subject_status_body("did:plc:a", None)["takedown"],
            json!({"applied": false})
        );
    }

    #[test]
    fn push_response_classification_matches_upstream() {
        assert!(classify_push_response(200, &Value::Null).is_ok());
        assert!(classify_push_response(400, &json!({"error": "NotFound"})).is_ok());
        assert!(classify_push_response(
            400,
            &json!({"error": "InvalidRequest", "message": "Could not find account"})
        )
        .is_ok());
        assert!(matches!(
            classify_push_response(
                400,
                &json!({"error": "InvalidRequest", "message": "Not a record in an audience space"})
            ),
            Err(ModError::InvalidRequest(_))
        ));
        assert!(matches!(
            classify_push_response(404, &Value::Null),
            Err(ModError::InvalidRequest(_))
        ));
        assert!(matches!(
            classify_push_response(422, &Value::Null),
            Err(ModError::InvalidRequest(_))
        ));
        assert!(matches!(
            classify_push_response(429, &Value::Null),
            Err(ModError::Unavailable(_))
        ));
        for transient in [401, 403, 408, 500, 503] {
            assert!(
                matches!(
                    classify_push_response(transient, &Value::Null),
                    Err(ModError::Internal(_))
                ),
                "HTTP {transient} must stay retryable (ModError::Internal)"
            );
        }
    }

    #[test]
    fn update_record_status_body_matches_strong_ref_lexicon() {
        let applied = update_record_status_body(
            "at:space/did:plc:space1111111111111111111/community.blacksky.space/s1/did:plc:author111111111111111111/app.bsky.feed.post/r1",
            "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            Some("BSKY-TAKEDOWN-42"),
        );
        assert_eq!(
            applied,
            json!({
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": "at:space/did:plc:space1111111111111111111/community.blacksky.space/s1/did:plc:author111111111111111111/app.bsky.feed.post/r1",
                    "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
                },
                "takedown": {
                    "applied": true,
                    "ref": "BSKY-TAKEDOWN-42",
                },
            })
        );
        let reversed = update_record_status_body(
            "at:space/did:plc:space1111111111111111111/community.blacksky.space/s1/did:plc:author111111111111111111/app.bsky.feed.post/r1",
            "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            None,
        );
        assert_eq!(
            reversed,
            json!({
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": "at:space/did:plc:space1111111111111111111/community.blacksky.space/s1/did:plc:author111111111111111111/app.bsky.feed.post/r1",
                    "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
                },
                "takedown": {
                    "applied": false,
                },
            })
        );
    }

    #[derive(Default)]
    struct RecordingMailer {
        calls: Mutex<Vec<Value>>,
        fail: bool,
    }

    #[async_trait]
    impl EmailSender for RecordingMailer {
        async fn send_email(
            &self,
            recipient_did: &str,
            subject: &str,
            content: &str,
        ) -> Result<(), ModError> {
            if let Ok(mut c) = self.calls.lock() {
                c.push(send_email_body(
                    recipient_did,
                    subject,
                    content,
                    "did:plc:labeler",
                ));
            }
            if self.fail {
                Err(ModError::Unavailable("down".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn mailer_sends_exactly_one_request_per_email_event() -> Result<(), ModError> {
        let mailer = RecordingMailer::default();
        let mut event = json!({"$type": MOD_EVENT_EMAIL, "subjectLine": "Hi", "content": "Body"});
        dispatch_mod_event_email(&mailer, Some("did:plc:a"), &mut event).await?;
        let calls = mailer.calls.lock().map(|c| c.clone()).unwrap_or_default();
        assert_eq!(
            calls,
            vec![
                json!({"subject": "Hi", "content": "Body", "recipientDid": "did:plc:a", "senderDid": "did:plc:labeler"})
            ]
        );
        assert_eq!(event["isDelivered"], json!(true));

        let mut takedown = json!({"$type": "tools.ozone.moderation.defs#modEventTakedown"});
        dispatch_mod_event_email(&mailer, Some("did:plc:a"), &mut takedown).await?;
        let mut empty = json!({"$type": MOD_EVENT_EMAIL, "subjectLine": "Hi", "content": ""});
        dispatch_mod_event_email(&mailer, Some("did:plc:a"), &mut empty).await?;
        assert_eq!(mailer.calls.lock().map(|c| c.len()).unwrap_or_default(), 1);
        assert!(takedown.get("isDelivered").is_none());

        assert!(matches!(
            dispatch_mod_event_email(&mailer, None, &mut event).await,
            Err(ModError::InvalidRequest(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn mailer_failure_marks_event_undelivered() -> Result<(), ModError> {
        let mailer = RecordingMailer {
            fail: true,
            ..Default::default()
        };
        let mut event = json!({"$type": MOD_EVENT_EMAIL, "subjectLine": "Hi", "content": "Body"});
        dispatch_mod_event_email(&mailer, Some("did:plc:a"), &mut event).await?;
        assert_eq!(event["isDelivered"], json!(false));
        Ok(())
    }

    #[test]
    fn update_blob_status_body_matches_repo_blob_ref_shape() {
        let applied = update_blob_status_body(
            "did:plc:alice",
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            Some("BSKY-TAKEDOWN-42"),
        );
        assert_eq!(
            applied,
            json!({
                "subject": {
                    "$type": "com.atproto.admin.defs#repoBlobRef",
                    "did": "did:plc:alice",
                    "cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
                },
                "takedown": {
                    "applied": true,
                    "ref": "BSKY-TAKEDOWN-42",
                }
            })
        );

        let reversed = update_blob_status_body(
            "did:plc:alice",
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            None,
        );
        assert_eq!(
            reversed,
            json!({
                "subject": {
                    "$type": "com.atproto.admin.defs#repoBlobRef",
                    "did": "did:plc:alice",
                    "cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
                },
                "takedown": {
                    "applied": false,
                }
            })
        );
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "unit-test mock upstream HTTP server"
    )]
    async fn outbound_labeler_service_jwts_use_labeler_fragment_and_bare_sender_did(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use axum::extract::State;
        use axum::http::HeaderMap;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use base64::Engine;
        use std::sync::Mutex;

        type Captured = Arc<Mutex<Vec<(String, Option<String>, Option<Value>)>>>;
        let captured: Captured = Arc::new(Mutex::new(Vec::new()));

        async fn capture_post(
            State((path, log)): State<(&'static str, Captured)>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> Json<Value> {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            if let Ok(mut g) = log.lock() {
                g.push((path.to_owned(), auth, Some(body)));
            }
            Json(json!({ "sent": true }))
        }

        async fn capture_get(
            State((path, log)): State<(&'static str, Captured)>,
            headers: HeaderMap,
        ) -> Json<Value> {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            if let Ok(mut g) = log.lock() {
                g.push((path.to_owned(), auth, None));
            }
            Json(json!({ "profiles": [] }))
        }

        let app = Router::new()
            .route(
                "/xrpc/com.atproto.admin.updateSubjectStatus",
                post(capture_post).with_state(("updateSubjectStatus", Arc::clone(&captured))),
            )
            .route(
                "/xrpc/com.atproto.admin.sendEmail",
                post(capture_post).with_state(("sendEmail", Arc::clone(&captured))),
            )
            .route(
                "/xrpc/app.bsky.actor.getProfiles",
                get(capture_get).with_state(("getProfiles", Arc::clone(&captured))),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base_url = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let labeler_did = "did:plc:labelerjwt00000000000001";
        let sk_hex = "1111111111111111111111111111111111111111111111111111111111111111";
        let clock = Arc::new(crate::clock::FakeClock::new(
            chrono::DateTime::from_timestamp(1_800_000_000, 0).ok_or("ts")?,
        ));
        let client = SafeClient::new(
            rsky_identity::safe_fetch::NetworkPolicy::PERMISSIVE,
            std::time::Duration::from_secs(5),
        )?;

        let pds_push = SafePdsPushClient::new(
            client.clone(),
            XrpcServiceTarget {
                url: base_url.clone(),
                did: "did:web:pds.test".to_owned(),
            },
            labeler_did.to_owned(),
            sk_hex.to_owned(),
            clock.clone(),
        );
        pds_push
            .update_subject_status("did:plc:subject000000000000001", Some("BSKY-TAKEDOWN-1"))
            .await?;

        let mailer = PdsEmailSender::new(
            client.clone(),
            XrpcServiceTarget {
                url: base_url.clone(),
                did: "did:web:pds.test".to_owned(),
            },
            labeler_did.to_owned(),
            sk_hex.to_owned(),
            clock.clone(),
        );
        mailer
            .send_email("did:plc:subject000000000000001", "Notice", "Body")
            .await?;

        let proxy = crate::host::AppViewProxy::new(client);
        let tenant = crate::config::TenantConfig {
            labeler_did: rsky_moderation_core::Did::parse(labeler_did)?,
            public_url: "http://127.0.0.1:3000".to_owned(),
            appview_url: Some(base_url),
            appview_did: Some("did:web:appview.test".to_owned()),
            appview_push_events: false,
            pds_url: None,
            pds_did: None,
            signing_key_hex: Some(sk_hex.to_owned()),
            service_tokens: crate::config::ServiceTokens::default(),
            peer_mod_policy: crate::config::PeerModPolicy::default(),
            daemons: crate::config::DaemonConfig::default(),
        };
        let _ = proxy
            .get(
                &tenant,
                clock.as_ref(),
                "app.bsky.actor.getProfiles",
                Some("actors=did:plc:subject000000000000001"),
            )
            .await?;

        server.abort();

        let entries = captured.lock().map_err(|_| "poisoned")?.clone();
        assert_eq!(entries.len(), 3);
        let expected_iss = format!("{labeler_did}#atproto_labeler");
        for (path, auth_hdr, body) in &entries {
            let token = auth_hdr
                .as_deref()
                .and_then(|h| h.strip_prefix("Bearer "))
                .ok_or_else(|| format!("missing Bearer auth on {path}"))?;
            let payload_b64 = token.split('.').nth(1).ok_or("jwt payload part")?;
            let payload_bytes =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64)?;
            let payload: Value = serde_json::from_slice(&payload_bytes)?;
            assert_eq!(
                payload.get("iss").and_then(Value::as_str),
                Some(expected_iss.as_str()),
                "JWT iss on {path} must carry #atproto_labeler"
            );
            if path == "sendEmail" {
                let sender_did = body
                    .as_ref()
                    .and_then(|b| b.get("senderDid"))
                    .and_then(Value::as_str);
                assert_eq!(
                    sender_did,
                    Some(labeler_did),
                    "sendEmail JSON senderDid must remain bare DID"
                );
            }
        }
        Ok(())
    }

    #[cfg(feature = "postgres")]
    pub(super) struct ScriptedPush {
        pub(super) did: String,
        pub(super) script: Mutex<Vec<Result<(), ModError>>>,
        pub(super) calls: AtomicUsize,
    }

    #[cfg(feature = "postgres")]
    #[async_trait]
    impl PdsPushClient for ScriptedPush {
        async fn update_subject_status(
            &self,
            did: &str,
            _takedown_ref: Option<&str>,
        ) -> Result<(), ModError> {
            if did != self.did {
                return Ok(());
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.script
                .lock()
                .map_err(|_| ModError::Internal("poisoned".to_owned()))?
                .pop()
                .unwrap_or(Ok(()))
        }

        async fn update_blob_status(
            &self,
            did: &str,
            _cid: &str,
            _takedown_ref: Option<&str>,
        ) -> Result<(), ModError> {
            if did != self.did {
                return Ok(());
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.script
                .lock()
                .map_err(|_| ModError::Internal("poisoned".to_owned()))?
                .pop()
                .unwrap_or(Ok(()))
        }

        async fn update_record_status(
            &self,
            _uri: &str,
            _cid: &str,
            _takedown_ref: Option<&str>,
        ) -> Result<(), ModError> {
            Ok(())
        }
    }

    #[cfg(feature = "postgres")]
    mod pg_tests {
        use super::super::*;
        use super::ScriptedPush;
        use crate::authz::ozone_member::OzoneMemberAuthorizer;
        use crate::clock::FakeClock;
        use crate::config::{DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig};
        use crate::host::OzoneHost;
        use crate::store::ozone_pg::daemons as sql;
        use crate::store::ozone_pg::{LabelSigner, OzonePgStore};
        use crate::store::ModerationStorage;
        use chrono::{DateTime, Utc};
        use deadpool_postgres::{Config, Pool, Runtime};
        use rsky_moderation_core::command::EmitEventCmd;
        use rsky_moderation_core::{Did, ModSubject, VerifiedCaller};
        use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
        use std::sync::Mutex;
        use tokio_postgres::NoTls;

        type TestResult = Result<(), Box<dyn std::error::Error>>;
        static SEQ: AtomicU32 = AtomicU32::new(0);
        const LABELER: &str = "did:plc:daemonlabeler";
        const SIGNING_KEY_HEX: &str =
            "2222222222222222222222222222222222222222222222222222222222222222";

        fn uniq(prefix: &str) -> String {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            format!("did:plc:{prefix}{n:0>4}x{}", std::process::id())
        }

        fn t0() -> Result<DateTime<Utc>, Box<dyn std::error::Error>> {
            Ok(DateTime::parse_from_rfc3339("2001-01-01T00:00:00Z")?.with_timezone(&Utc))
        }

        fn pool() -> Result<Pool, Box<dyn std::error::Error>> {
            let mut cfg = Config::new();
            cfg.url = Some(crate::config::test_database_url()?);
            Ok(cfg.create_pool(Some(Runtime::Tokio1), NoTls)?)
        }

        async fn host(
            pool: &Pool,
            clock: Arc<FakeClock>,
        ) -> Result<Arc<OzoneHost>, Box<dyn std::error::Error>> {
            host_with_pds(pool, clock, None).await
        }

        async fn host_with_pds(
            pool: &Pool,
            clock: Arc<FakeClock>,
            pds_url: Option<String>,
        ) -> Result<Arc<OzoneHost>, Box<dyn std::error::Error>> {
            let raw = OzonePgStore::new(pool.clone());
            let signing_key_id = raw.ensure_signing_key("did:key:daemon-test-signer").await?;
            let ozone = Arc::new(raw.with_label_signer(LabelSigner {
                src: LABELER.to_owned(),
                signing_key_hex: SIGNING_KEY_HEX.to_owned(),
                signing_key_id,
            }));
            let tenant = TenantConfig {
                labeler_did: Did::parse(LABELER)?,
                public_url: "http://127.0.0.1:0".to_owned(),
                appview_url: None,
                appview_did: None,
                appview_push_events: false,
                pds_did: pds_url.as_ref().map(|_| "did:web:pds.test".to_owned()),
                pds_url,
                signing_key_hex: None,
                service_tokens: ServiceTokens::default(),
                peer_mod_policy: PeerModPolicy::default(),
                daemons: DaemonConfig::default(),
            };
            Ok(Arc::new(OzoneHost::new(
                tenant,
                Arc::new(OzoneMemberAuthorizer::with_store(ozone.clone())),
                clock,
                ModerationStorage::Postgres { ozone },
            )))
        }

        static QUEUE_ROUTER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_leader_lock_excludes_second_session() -> TestResult {
            let _guard = QUEUE_ROUTER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let runner = DaemonRunner::new(
                DaemonConfig::default(),
                host(&pool, Arc::new(FakeClock::new(t0()?))).await?,
            )?;
            let a = pool.get().await?;
            let b = pool.get().await?;
            assert!(sql::try_acquire_leader_lock(&**a, LEADER_LOCK_QUEUE_ROUTER).await?);
            assert!(!sql::try_acquire_leader_lock(&**b, LEADER_LOCK_QUEUE_ROUTER).await?);
            assert_eq!(runner.run_queue_router_once().await?, DaemonRun::Skipped);
            assert!(sql::release_leader_lock(&**a, LEADER_LOCK_QUEUE_ROUTER).await?);
            assert!(matches!(
                runner.run_queue_router_once().await?,
                DaemonRun::Ran(_)
            ));
            assert!(sql::try_acquire_leader_lock(&**b, LEADER_LOCK_QUEUE_ROUTER).await?);
            assert!(sql::release_leader_lock(&**b, LEADER_LOCK_QUEUE_ROUTER).await?);
            Ok(())
        }

        static PUSHER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_event_pusher_retries_500_then_delivers_once() -> TestResult {
            let _guard = PUSHER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let did = uniq("push");
            let push = Arc::new(ScriptedPush {
                did: did.clone(),
                script: Mutex::new(vec![Ok(()), Err(ModError::Internal("500".to_owned()))]),
                calls: AtomicUsize::new(0),
            });
            let runner = Arc::new(
                DaemonRunner::new(DaemonConfig::default(), host(&pool, clock.clone()).await?)?
                    .with_pds_push(push.clone()),
            );
            let client = pool.get().await?;
            client
                .execute(
                    r#"INSERT INTO public.repo_push_event ("eventType", "subjectDid", "takedownRef") VALUES ('pds_takedown', $1, 'ref-1')"#,
                    &[&did],
                )
                .await?;
            let (c, d) = (&client, &did);
            let state = || async move {
                let row = c
                    .query_one(
                        r#"SELECT attempts, "confirmedAt" IS NOT NULL AS confirmed FROM public.repo_push_event WHERE "subjectDid" = $1"#,
                        &[d],
                    )
                    .await?;
                Ok::<_, tokio_postgres::Error>((row.get::<_, i32>(0), row.get::<_, bool>(1)))
            };

            runner.run_event_pusher_once().await?;
            assert_eq!(state().await?, (1, false));
            clock.advance(chrono::Duration::seconds(10));
            runner.run_event_pusher_once().await?;
            assert_eq!(
                push.calls.load(Ordering::SeqCst),
                1,
                "backoff window must hold"
            );

            clock.advance(chrono::Duration::seconds(31));
            let (r1, r2) = tokio::join!(
                runner.run_event_pusher_once(),
                runner.run_event_pusher_once()
            );
            r1?;
            r2?;
            assert_eq!(state().await?, (1, true));
            runner.run_event_pusher_once().await?;
            assert_eq!(
                push.calls.load(Ordering::SeqCst),
                2,
                "delivered exactly once"
            );
            Ok(())
        }

        static REVERSER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_event_reverser_lifts_expired_suspension_and_mute() -> TestResult {
            let _guard = REVERSER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let h = host(&pool, clock.clone()).await?;
            let runner = DaemonRunner::new(DaemonConfig::default(), h.clone())?;
            let did = uniq("rev");
            let emit = |event: Value| {
                let h = h.clone();
                let did = did.clone();
                async move {
                    h.emit_event(
                        &VerifiedCaller::LegacyBasicAdmin,
                        EmitEventCmd::new(
                            event,
                            ModSubject::Account(Did::parse(did.clone())?),
                            json!({"$type": "com.atproto.admin.defs#repoRef", "did": did}),
                            Did::parse("did:plc:revmod")?,
                            Vec::new(),
                            None,
                            None,
                        )?,
                    )
                    .await
                }
            };
            emit(json!({"$type": "tools.ozone.moderation.defs#modEventTakedown", "durationInHours": 1})).await?;
            emit(
                json!({"$type": "tools.ozone.moderation.defs#modEventMute", "durationInHours": 1}),
            )
            .await?;
            let client = pool.get().await?;
            let (c, d) = (&client, &did);
            let status = || async move {
                let row = c
                    .query_one(
                        r#"SELECT takendown, "suspendUntil", "muteUntil" FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = ''"#,
                        &[d],
                    )
                    .await?;
                Ok::<_, tokio_postgres::Error>((
                    row.get::<_, bool>(0),
                    row.get::<_, Option<String>>(1),
                    row.get::<_, Option<String>>(2),
                ))
            };
            let (takendown, suspend, mute) = status().await?;
            assert!(takendown && suspend.is_some() && mute.is_some());

            assert_eq!(runner.run_event_reverser_once().await?, DaemonRun::Ran(0));
            clock.advance(chrono::Duration::hours(2));
            assert_eq!(runner.run_event_reverser_once().await?, DaemonRun::Ran(2));
            let (takendown, suspend, mute) = status().await?;
            assert!(!takendown);
            assert!(suspend.is_none());
            assert!(mute.is_none());
            assert_eq!(runner.run_event_reverser_once().await?, DaemonRun::Ran(0));
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_strike_expiry_recounts_and_advances_cursor() -> TestResult {
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let runner =
                DaemonRunner::new(DaemonConfig::default(), host(&pool, clock.clone()).await?)?;
            let did = uniq("strike");
            let client = pool.get().await?;
            sql::set_job_cursor(
                &**client,
                sql::STRIKE_EXPIRY_JOB,
                "2000-01-01T00:00:00.000Z",
            )
            .await?;
            for (count, expires) in [(2, Some("2000-06-01T00:00:00.000Z")), (1, None)] {
                client
                    .execute(
                        r#"INSERT INTO public.moderation_event (action, "subjectType", "subjectDid", "createdAt", "createdBy", "strikeCount", "strikeExpiresAt")
VALUES ('tools.ozone.moderation.defs#modEventTakedown', 'com.atproto.admin.defs#repoRef', $1, '2000-01-01T00:00:00.000Z', 'did:plc:mod', $2, $3)"#,
                        &[&did, &count, &expires],
                    )
                    .await?;
            }
            assert!(matches!(runner.run_strike_expiry_once().await?, DaemonRun::Ran(n) if n >= 1));
            let row = client
                .query_one(
                    r#"SELECT "activeStrikeCount", "totalStrikeCount" FROM public.account_strike WHERE did = $1"#,
                    &[&did],
                )
                .await?;
            assert_eq!((row.get::<_, i32>(0), row.get::<_, i32>(1)), (1, 3));
            assert_eq!(
                sql::get_job_cursor(&**client, sql::STRIKE_EXPIRY_JOB).await?,
                Some(clock.now_iso_ms())
            );
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_mv_refresher_refreshes_all_stats_views() -> TestResult {
            let pool = pool()?;
            let runner = DaemonRunner::new(
                DaemonConfig::default(),
                host(&pool, Arc::new(FakeClock::new(t0()?))).await?,
            )?;
            assert_eq!(runner.run_mv_refresher_once().await?, DaemonRun::Ran(4));
            assert_eq!(runner.run_mv_refresher_once().await?, DaemonRun::Ran(4));
            let client = pool.get().await?;
            let stmt_to: String = client
                .query_one("SHOW statement_timeout", &[])
                .await?
                .get(0);
            let lock_to: String = client.query_one("SHOW lock_timeout", &[]).await?.get(0);
            assert_ne!(stmt_to, "10min", "statement_timeout leaked into pool");
            assert_ne!(lock_to, "1min", "lock_timeout leaked into pool");
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_event_reverser_reverses_expired_space_record_and_member() -> TestResult {
            let _guard = REVERSER_TEST_LOCK.lock().await;
            use crate::store::space_pg::{commit_space_transition, PgSpaceModStore};
            use rsky_moderation_core::space_sm::{compute_space_transition, EVT_TAKEDOWN};
            use rsky_moderation_core::{Nsid, RecordKey, SpaceRef};

            let pool = pool()?;
            let space_store = PgSpaceModStore::new(pool.clone());
            space_store.run_migrations().await?;

            let clock = Arc::new(FakeClock::new(t0()?));
            let h = host(&pool, clock.clone()).await?;
            let runner = DaemonRunner::new(DaemonConfig::default(), Arc::clone(&h))?;
            let tenant_did = h.tenant().labeler_did.as_str().to_owned();
            let now_iso = clock.now_iso_ms();

            let space = SpaceRef {
                space_did: uniq("spcrev"),
                space_type: "app.bsky.feed.post".to_owned(),
                skey: "rev1".to_owned(),
            };
            let author = Did::parse(uniq("spcmem"))?;
            let rec_subject = ModSubject::SpaceRecord {
                space: space.clone(),
                author: author.clone(),
                collection: Nsid::parse("app.bsky.feed.post")?,
                rkey: RecordKey::parse("3k2yihcrp6f2c")?,
                cid: None,
            };
            let mem_subject = ModSubject::SpaceMember {
                space: space.clone(),
                member: author.clone(),
            };

            let takedown = json!({
                "$type": EVT_TAKEDOWN,
                "durationInHours": 1,
                "comment": "temp space takedown",
            });
            for subject in [&rec_subject, &mem_subject] {
                let s = subject.clone();
                let ev = takedown.clone();
                let t_did = tenant_did.clone();
                let n_iso = now_iso.clone();
                commit_space_transition(&pool, &tenant_did, subject, None, move |current| {
                    compute_space_transition(current, &t_did, &s, &ev, "did:plc:mod", &n_iso)
                })
                .await?;
            }

            assert!(
                space_store
                    .is_member_banned(&tenant_did, &space.to_string(), author.as_str(), &now_iso)
                    .await?
            );

            clock.advance(chrono::Duration::hours(2));
            let after_iso = clock.now_iso_ms();
            assert!(
                matches!(runner.run_event_reverser_once().await?, DaemonRun::Ran(n) if n >= 2),
                "expected both SpaceRecord and SpaceMember takedowns to reverse"
            );

            let client = pool.get().await?;
            for key in [rec_subject.canonical_key(), mem_subject.canonical_key()] {
                let row = client
                    .query_one(
                        "SELECT takendown, suspend_until FROM rsky_mod.space_subject_status WHERE tenant_did = $1 AND subject_key = $2",
                        &[&tenant_did, &key],
                    )
                    .await?;
                assert!(
                    !row.get::<_, bool>(0),
                    "{key} should no longer be takendown"
                );
                assert!(
                    row.get::<_, Option<String>>(1).is_none(),
                    "{key} suspend_until should be cleared"
                );
            }
            assert!(
                !space_store
                    .is_member_banned(&tenant_did, &space.to_string(), author.as_str(), &after_iso)
                    .await?
            );
            Ok(())
        }

        #[cfg(feature = "http")]
        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_event_pusher_pushes_blob_takedown_reversal_and_handles_429_and_500(
        ) -> TestResult {
            use axum::extract::State;
            use axum::http::StatusCode;
            use axum::routing::post;
            use axum::{Json, Router};
            use rsky_identity::safe_fetch::NetworkPolicy;
            use std::collections::VecDeque;
            use std::time::Duration;

            let _guard = PUSHER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));

            let did = uniq("blobpush");
            let post_uri = format!("at://{did}/app.bsky.feed.post/3kblob1");
            let blob_cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

            let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
            let responses: Arc<Mutex<VecDeque<StatusCode>>> =
                Arc::new(Mutex::new(VecDeque::from([
                    StatusCode::TOO_MANY_REQUESTS,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    StatusCode::OK,
                    StatusCode::OK,
                ])));
            type MockState = (
                Arc<Mutex<Vec<Value>>>,
                Arc<Mutex<VecDeque<StatusCode>>>,
                String,
            );
            let target_did = did.clone();
            let state: MockState = (Arc::clone(&received), Arc::clone(&responses), target_did);
            #[expect(
                clippy::disallowed_methods,
                reason = "in-process mock PDS HTTP server in unit test"
            )]
            let app = Router::new()
                .route(
                    "/xrpc/com.atproto.admin.updateSubjectStatus",
                    post(
                        |State((rec, resps, want_did)): State<MockState>,
                         Json(body): Json<Value>| async move {
                            let is_ours = body.pointer("/subject/$type").and_then(Value::as_str)
                                == Some("com.atproto.admin.defs#repoBlobRef")
                                && body.pointer("/subject/did").and_then(Value::as_str)
                                    == Some(want_did.as_str());
                            if !is_ours {
                                return (StatusCode::OK, Json(json!({})));
                            }
                            if let Ok(mut g) = rec.lock() {
                                g.push(body);
                            }
                            let code = resps
                                .lock()
                                .ok()
                                .and_then(|mut q| q.pop_front())
                                .unwrap_or(StatusCode::OK);
                            (code, Json(json!({})))
                        },
                    ),
                )
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let pds_url = format!("http://127.0.0.1:{port}");
            let safe_client = SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5))?;
            let pds_push = Arc::new(SafePdsPushClient::new(
                safe_client,
                XrpcServiceTarget {
                    url: pds_url.clone(),
                    did: "did:web:pds.test".to_owned(),
                },
                "did:plc:labeler".to_owned(),
                "1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
                clock.clone(),
            ));

            let ozone = Arc::new(
                OzonePgStore::new(pool.clone()).with_label_signer(LabelSigner {
                    src: "did:plc:labeler".to_owned(),
                    signing_key_hex:
                        "1111111111111111111111111111111111111111111111111111111111111111"
                            .to_owned(),
                    signing_key_id: 1,
                }),
            );
            let tenant = TenantConfig {
                labeler_did: Did::parse("did:plc:labeler")?,
                public_url: "http://localhost".to_owned(),
                appview_url: None,
                appview_did: None,
                appview_push_events: false,
                pds_url: Some(pds_url),
                pds_did: Some("did:web:pds.test".to_owned()),
                signing_key_hex: None,
                service_tokens: ServiceTokens::default(),
                peer_mod_policy: PeerModPolicy::default(),
                daemons: DaemonConfig::default(),
            };
            let h = Arc::new(OzoneHost::new(
                tenant,
                Arc::new(OzoneMemberAuthorizer::with_store(ozone.clone())),
                clock.clone(),
                ModerationStorage::Postgres { ozone },
            ));
            let runner =
                DaemonRunner::new(DaemonConfig::default(), Arc::clone(&h))?.with_pds_push(pds_push);

            let subject = ModSubject::parse_record_uri(
                &post_uri,
                Some("bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned()),
            )?;
            let raw_subject = json!({
                "$type": "com.atproto.repo.strongRef",
                "uri": post_uri,
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            });

            // 1. Record takedown with blob CID enqueues blob_push_event.
            h.emit_event(
                &VerifiedCaller::LegacyBasicAdmin,
                EmitEventCmd::new(
                    json!({
                        "$type": "tools.ozone.moderation.defs#modEventTakedown",
                        "comment": "blob takedown"
                    }),
                    subject.clone(),
                    raw_subject.clone(),
                    Did::parse("did:plc:blobmod")?,
                    vec![blob_cid.to_owned()],
                    None,
                    None,
                )?,
            )
            .await?;

            let client = pool.get().await?;
            let (c, d) = (&client, &did);
            let blob_state = || async move {
                let row = c
                    .query_one(
                        r#"SELECT attempts, "confirmedAt" IS NOT NULL AS confirmed, "takedownRef" FROM public.blob_push_event WHERE "subjectDid" = $1 AND "subjectBlobCid" = $2 AND "eventType" = 'pds_takedown'"#,
                        &[d, &blob_cid],
                    )
                    .await?;
                Ok::<_, tokio_postgres::Error>((
                    row.get::<_, i32>(0),
                    row.get::<_, bool>(1),
                    row.get::<_, Option<String>>(2),
                ))
            };

            // 2. First run hits 429: deferred without spending an attempt.
            let run1 = runner.run_event_pusher_once().await?;
            assert!(matches!(run1, DaemonRun::Ran(r) if r.deferred >= 1 && r.failed == 0));
            let (att1, conf1, ref1) = blob_state().await?;
            assert_eq!((att1, conf1), (0, false));
            assert!(ref1
                .as_deref()
                .is_some_and(|r| r.starts_with("BSKY-TAKEDOWN-")));

            // 3. Second run hits 500: attempts increments to 1, unconfirmed.
            let run2 = runner.run_event_pusher_once().await?;
            assert!(matches!(run2, DaemonRun::Ran(r) if r.failed >= 1));
            let (att2, conf2, _) = blob_state().await?;
            assert_eq!((att2, conf2), (1, false));

            // 4. Advance past 30s retry window -> 200 OK confirms takedown.
            clock.advance(chrono::Duration::seconds(31));
            let run3 = runner.run_event_pusher_once().await?;
            assert!(matches!(run3, DaemonRun::Ran(r) if r.confirmed >= 1));
            let (att3, conf3, _) = blob_state().await?;
            assert_eq!((att3, conf3), (1, true));

            // 5. Reverse takedown resets blob_push_event with takedownRef=NULL, attempts=0, confirmedAt=NULL.
            h.emit_event(
                &VerifiedCaller::LegacyBasicAdmin,
                EmitEventCmd::new(
                    json!({
                        "$type": "tools.ozone.moderation.defs#modEventReverseTakedown",
                        "comment": "blob restore"
                    }),
                    subject,
                    raw_subject,
                    Did::parse("did:plc:blobmod")?,
                    vec![blob_cid.to_owned()],
                    None,
                    None,
                )?,
            )
            .await?;
            let (att_rev, conf_rev, ref_rev) = blob_state().await?;
            assert_eq!((att_rev, conf_rev, ref_rev), (0, false, None));

            // 6. Pusher delivers reversal (applied: false, no ref) and confirms.
            let run4 = runner.run_event_pusher_once().await?;
            assert!(matches!(run4, DaemonRun::Ran(r) if r.confirmed >= 1));
            let (att_done, conf_done, ref_done) = blob_state().await?;
            assert_eq!((att_done, conf_done, ref_done), (0, true, None));

            let payloads = received
                .lock()
                .map_err(|_| ModError::Internal("poisoned".to_owned()))?
                .clone();
            assert_eq!(payloads.len(), 4);
            assert_eq!(
                payloads[2]["subject"],
                json!({
                    "$type": "com.atproto.admin.defs#repoBlobRef",
                    "did": did,
                    "cid": blob_cid,
                })
            );
            assert_eq!(payloads[2]["takedown"]["applied"], json!(true));
            assert_eq!(
                payloads[3],
                json!({
                    "subject": {
                        "$type": "com.atproto.admin.defs#repoBlobRef",
                        "did": did,
                        "cid": blob_cid,
                    },
                    "takedown": {
                        "applied": false,
                    }
                })
            );

            server.abort();
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_blob_push_mid_flight_reversal_is_not_clobbered_by_stale_confirm() -> TestResult
        {
            struct MidFlightReversingPush {
                pool: Pool,
                did: String,
                cid: String,
                reversed_once: std::sync::atomic::AtomicBool,
                seen_refs: Mutex<Vec<Option<String>>>,
            }

            #[async_trait]
            impl PdsPushClient for MidFlightReversingPush {
                async fn update_subject_status(
                    &self,
                    _did: &str,
                    _takedown_ref: Option<&str>,
                ) -> Result<(), ModError> {
                    Ok(())
                }

                async fn update_blob_status(
                    &self,
                    did: &str,
                    cid: &str,
                    takedown_ref: Option<&str>,
                ) -> Result<(), ModError> {
                    if did != self.did || cid != self.cid {
                        return Ok(());
                    }
                    if let Ok(mut g) = self.seen_refs.lock() {
                        g.push(takedown_ref.map(ToOwned::to_owned));
                    }
                    // Simulate a moderator reversal committing while the takedown HTTP call is in flight.
                    if takedown_ref.is_some() && !self.reversed_once.swap(true, Ordering::SeqCst) {
                        let client = self
                            .pool
                            .get()
                            .await
                            .map_err(|e| ModError::Internal(e.to_string()))?;
                        client
                            .execute(
                                r#"UPDATE public.blob_push_event
SET "takedownRef" = NULL, "confirmedAt" = NULL, attempts = 0, "lastAttempted" = NULL
WHERE "subjectDid" = $1 AND "subjectBlobCid" = $2 AND "eventType" = 'pds_takedown'"#,
                                &[&self.did, &self.cid],
                            )
                            .await
                            .map_err(|e| ModError::Internal(e.to_string()))?;
                    }
                    Ok(())
                }

                async fn update_record_status(
                    &self,
                    _uri: &str,
                    _cid: &str,
                    _takedown_ref: Option<&str>,
                ) -> Result<(), ModError> {
                    Ok(())
                }
            }

            let _guard = PUSHER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let did = uniq("midrev");
            let cid = "bafkreimidflight000000000000000000000000000000000000000000001";

            let client = pool.get().await?;
            // Also insert an unconfigured appview_takedown row before ours to verify it never starves pds_takedown.
            client
                .execute(
                    r#"INSERT INTO public.blob_push_event ("eventType", "subjectDid", "subjectBlobCid", "takedownRef")
VALUES ('appview_takedown', $1, $2, 'BSKY-TAKEDOWN-999'),
       ('pds_takedown', $1, $2, 'BSKY-TAKEDOWN-100')"#,
                    &[&did, &cid],
                )
                .await?;

            let push = Arc::new(MidFlightReversingPush {
                pool: pool.clone(),
                did: did.clone(),
                cid: cid.to_owned(),
                reversed_once: std::sync::atomic::AtomicBool::new(false),
                seen_refs: Mutex::new(Vec::new()),
            });
            let runner =
                DaemonRunner::new(DaemonConfig::default(), host(&pool, clock.clone()).await?)?
                    .with_pds_push(push.clone());

            // First cycle: takedown HTTP returns 200, but reversal landed mid-flight -> CAS must NOT confirm!
            runner.run_event_pusher_once().await?;
            let row1 = client
                .query_one(
                    r#"SELECT "takedownRef", "confirmedAt" IS NOT NULL FROM public.blob_push_event
WHERE "subjectDid" = $1 AND "subjectBlobCid" = $2 AND "eventType" = 'pds_takedown'"#,
                    &[&did, &cid],
                )
                .await?;
            assert_eq!(row1.get::<_, Option<String>>(0), None);
            assert!(
                !row1.get::<_, bool>(1),
                "stale takedown confirm must not clobber mid-flight reversal"
            );

            // Second cycle: delivers the reversal (None) and confirms it.
            runner.run_event_pusher_once().await?;
            let row2 = client
                .query_one(
                    r#"SELECT "takedownRef", "confirmedAt" IS NOT NULL FROM public.blob_push_event
WHERE "subjectDid" = $1 AND "subjectBlobCid" = $2 AND "eventType" = 'pds_takedown'"#,
                    &[&did, &cid],
                )
                .await?;
            assert_eq!(row2.get::<_, Option<String>>(0), None);
            assert!(row2.get::<_, bool>(1), "reversal must now be confirmed");

            let seen = push
                .seen_refs
                .lock()
                .map_err(|_| ModError::Internal("poisoned".to_owned()))?
                .clone();
            assert_eq!(seen, vec![Some("BSKY-TAKEDOWN-100".to_owned()), None]);
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_event_pusher_429_on_appview_does_not_starve_pds() -> TestResult {
            struct FixedPush {
                result: Result<(), ModError>,
            }
            #[async_trait]
            impl PdsPushClient for FixedPush {
                async fn update_subject_status(
                    &self,
                    _did: &str,
                    _takedown_ref: Option<&str>,
                ) -> Result<(), ModError> {
                    self.result.clone()
                }
                async fn update_blob_status(
                    &self,
                    _did: &str,
                    _cid: &str,
                    _takedown_ref: Option<&str>,
                ) -> Result<(), ModError> {
                    self.result.clone()
                }
                async fn update_record_status(
                    &self,
                    _uri: &str,
                    _cid: &str,
                    _takedown_ref: Option<&str>,
                ) -> Result<(), ModError> {
                    self.result.clone()
                }
            }

            let _guard = PUSHER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let did_av = uniq("av429");
            let did_pds = uniq("pdsok");
            let cid = "bafkrei429isolation00000000000000000000000000000000000000001";
            let client = pool.get().await?;
            client
                .execute(
                    r#"INSERT INTO public.repo_push_event ("eventType", "subjectDid", "takedownRef")
VALUES ('appview_takedown', $1, 'BSKY-TAKEDOWN-1'),
       ('pds_takedown', $2, 'BSKY-TAKEDOWN-2')"#,
                    &[&did_av, &did_pds],
                )
                .await?;
            client
                .execute(
                    r#"INSERT INTO public.blob_push_event ("eventType", "subjectDid", "subjectBlobCid", "takedownRef")
VALUES ('appview_takedown', $1, $3, 'BSKY-TAKEDOWN-3'),
       ('pds_takedown', $2, $3, 'BSKY-TAKEDOWN-4')"#,
                    &[&did_av, &did_pds, &cid],
                )
                .await?;

            let runner =
                DaemonRunner::new(DaemonConfig::default(), host(&pool, clock.clone()).await?)?
                    .with_appview_push(Arc::new(FixedPush {
                        result: Err(ModError::Unavailable("rate limited".to_owned())),
                    }))
                    .with_pds_push(Arc::new(FixedPush { result: Ok(()) }));

            let run = runner.run_event_pusher_once().await?;
            assert!(matches!(run, DaemonRun::Ran(r) if r.deferred == 2 && r.confirmed >= 2));

            let repo_av_conf: bool = client
                .query_one(
                    r#"SELECT "confirmedAt" IS NOT NULL FROM public.repo_push_event WHERE "subjectDid" = $1 AND "eventType" = 'appview_takedown'"#,
                    &[&did_av],
                )
                .await?
                .get(0);
            let repo_pds_conf: bool = client
                .query_one(
                    r#"SELECT "confirmedAt" IS NOT NULL FROM public.repo_push_event WHERE "subjectDid" = $1 AND "eventType" = 'pds_takedown'"#,
                    &[&did_pds],
                )
                .await?
                .get(0);
            let blob_av_conf: bool = client
                .query_one(
                    r#"SELECT "confirmedAt" IS NOT NULL FROM public.blob_push_event WHERE "subjectDid" = $1 AND "subjectBlobCid" = $2 AND "eventType" = 'appview_takedown'"#,
                    &[&did_av, &cid],
                )
                .await?
                .get(0);
            let blob_pds_conf: bool = client
                .query_one(
                    r#"SELECT "confirmedAt" IS NOT NULL FROM public.blob_push_event WHERE "subjectDid" = $1 AND "subjectBlobCid" = $2 AND "eventType" = 'pds_takedown'"#,
                    &[&did_pds, &cid],
                )
                .await?
                .get(0);
            assert!(!repo_av_conf);
            assert!(repo_pds_conf);
            assert!(!blob_av_conf);
            assert!(blob_pds_conf);
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_event_reverser_reverses_timed_record_blob_takedowns() -> TestResult {
            let _guard = REVERSER_TEST_LOCK.lock().await;
            let _push_guard = PUSHER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let h =
                host_with_pds(&pool, clock.clone(), Some("http://127.0.0.1:0".to_owned())).await?;
            let did = uniq("timedblob");
            let uri = format!("at://{did}/app.bsky.feed.post/timed1");
            let cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
            let blob_keep = "bafkreikeepblob000000000000000000000000000000000000000000002";
            let blob_rev = "bafkreirevblob0000000000000000000000000000000000000000000001";
            let subject = ModSubject::parse_record_uri(&uri, Some(cid.to_owned()))?;
            let raw_subject =
                json!({ "$type": "com.atproto.repo.strongRef", "uri": uri, "cid": cid });

            h.emit_event(
                &VerifiedCaller::LegacyBasicAdmin,
                EmitEventCmd::new(
                    json!({
                        "$type": "tools.ozone.moderation.defs#modEventTakedown",
                        "durationInHours": 2,
                    }),
                    subject.clone(),
                    raw_subject.clone(),
                    Did::parse("did:plc:mod")?,
                    vec![blob_rev.to_owned(), blob_keep.to_owned()],
                    None,
                    None,
                )?,
            )
            .await?;

            // Manual record reverseTakedown replaces subjectBlobCids with all stored status.blobCids
            // (matching upstream Ozone emitEvent.ts + status.ts), resetting both blob_push_event rows.
            h.emit_event(
                &VerifiedCaller::LegacyBasicAdmin,
                EmitEventCmd::new(
                    json!({
                        "$type": "tools.ozone.moderation.defs#modEventReverseTakedown",
                        "comment": "manual reverse without blob cids"
                    }),
                    subject.clone(),
                    raw_subject.clone(),
                    Did::parse("did:plc:mod")?,
                    vec![],
                    None,
                    None,
                )?,
            )
            .await?;
            let client = pool.get().await?;
            let after_manual: Value = client
                .query_one(
                    r#"SELECT "blobCids" FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = 'app.bsky.feed.post/timed1'"#,
                    &[&did],
                )
                .await?
                .get(0);
            assert_eq!(after_manual, json!([blob_rev, blob_keep]));
            for blob_cid in [blob_rev, blob_keep] {
                let row = client
                    .query_one(
                        r#"SELECT "takedownRef", "confirmedAt" IS NOT NULL, attempts FROM public.blob_push_event WHERE "subjectDid" = $1 AND "subjectBlobCid" = $2 AND "eventType" = 'pds_takedown'"#,
                        &[&did, &blob_cid],
                    )
                    .await?;
                assert_eq!(row.get::<_, Option<String>>(0), None);
                assert!(!row.get::<_, bool>(1));
                assert_eq!(row.get::<_, i32>(2), 0);
            }

            // Re-takedown with durationInHours=1 and blob_rev, advance clock past expiry, run reverser.
            h.emit_event(
                &VerifiedCaller::LegacyBasicAdmin,
                EmitEventCmd::new(
                    json!({
                        "$type": "tools.ozone.moderation.defs#modEventTakedown",
                        "durationInHours": 1,
                    }),
                    subject,
                    raw_subject,
                    Did::parse("did:plc:mod")?,
                    vec![blob_rev.to_owned()],
                    None,
                    None,
                )?,
            )
            .await?;
            clock.advance(chrono::Duration::hours(2));
            let runner = DaemonRunner::new(DaemonConfig::default(), h)?;
            runner.run_event_reverser_once().await?;

            let rev_row = client
                .query_one(
                    r#"SELECT "takedownRef", "confirmedAt" IS NOT NULL, attempts FROM public.blob_push_event WHERE "subjectDid" = $1 AND "subjectBlobCid" = $2 AND "eventType" = 'pds_takedown'"#,
                    &[&did, &blob_rev],
                )
                .await?;
            assert_eq!(rev_row.get::<_, Option<String>>(0), None);
            assert!(!rev_row.get::<_, bool>(1));
            assert_eq!(rev_row.get::<_, i32>(2), 0);

            let after_exp: Value = client
                .query_one(
                    r#"SELECT "blobCids" FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = 'app.bsky.feed.post/timed1'"#,
                    &[&did],
                )
                .await?
                .get(0);
            assert_eq!(after_exp, json!([blob_rev]));
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_timed_tag_inserts_expiring_tag_and_reverser_removes_on_expiry() -> TestResult {
            let _guard = REVERSER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let h = host(&pool, clock.clone()).await?;
            let did = uniq("exptag");
            let subject = ModSubject::Account(Did::parse(did.clone())?);
            let raw_subject = json!({ "$type": "com.atproto.admin.defs#repoRef", "did": did });

            h.emit_event(
                &VerifiedCaller::LegacyBasicAdmin,
                EmitEventCmd::new(
                    json!({
                        "$type": "tools.ozone.moderation.defs#modEventTag",
                        "add": ["temp-watch", "keep-me"],
                        "remove": [],
                        "durationInHours": 1,
                    }),
                    subject.clone(),
                    raw_subject.clone(),
                    Did::parse("did:plc:mod")?,
                    vec![],
                    None,
                    None,
                )?,
            )
            .await?;

            // Re-adding keep-me without durationInHours removes its expiring_tag row.
            h.emit_event(
                &VerifiedCaller::LegacyBasicAdmin,
                EmitEventCmd::new(
                    json!({
                        "$type": "tools.ozone.moderation.defs#modEventTag",
                        "add": ["keep-me"],
                        "remove": [],
                    }),
                    subject,
                    raw_subject,
                    Did::parse("did:plc:mod")?,
                    vec![],
                    None,
                    None,
                )?,
            )
            .await?;

            let client = pool.get().await?;
            let exp_tags: Vec<String> = client
                .query(
                    r#"SELECT tag FROM public.expiring_tag WHERE did = $1 ORDER BY tag"#,
                    &[&did],
                )
                .await?
                .iter()
                .map(|r| r.get(0))
                .collect();
            assert_eq!(exp_tags, vec!["temp-watch".to_owned()]);

            clock.advance(chrono::Duration::hours(2));
            let runner = DaemonRunner::new(DaemonConfig::default(), h)?;
            runner.run_event_reverser_once().await?;

            let status_tags: Value = client
                .query_one(
                    r#"SELECT tags FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = ''"#,
                    &[&did],
                )
                .await?
                .get(0);
            assert_eq!(status_tags, json!(["keep-me"]));
            let remaining: i64 = client
                .query_one(
                    r#"SELECT count(*) FROM public.expiring_tag WHERE did = $1"#,
                    &[&did],
                )
                .await?
                .get(0);
            assert_eq!(remaining, 0);
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_event_reverser_skips_escalated_permanent_space_ban() -> TestResult {
            let _guard = REVERSER_TEST_LOCK.lock().await;
            use crate::store::space_pg::{commit_space_transition_opt, run_space_migrations};
            use rsky_moderation_core::space_sm::{compute_space_transition, EVT_REVERSE_TAKEDOWN};

            let pool = pool()?;
            run_space_migrations(&pool).await?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let h = host(&pool, clock).await?;
            let tenant = h.tenant().labeler_did.to_string();
            let space_uri = "at:space/did:plc:toctouowner/app.example.space/s1";
            let member = uniq("toctou");
            let subject = ModSubject::parse_record_uri(
                &format!("{space_uri}/{member}/app.example.post/p1"),
                Some("bafyreitoctou".to_owned()),
            )?;
            let now = h.clock().now_iso_ms();

            // Simulate concurrent escalation: row was originally due, then updated to permanent (suspend_until = None).
            let escalate = json!({
                "$type": "tools.ozone.moderation.defs#modEventTakedown",
                "comment": "permanent escalation",
            });
            commit_space_transition_opt(&pool, &tenant, &subject, None, |cur| {
                compute_space_transition(cur, &tenant, &subject, &escalate, &tenant, &now).map(Some)
            })
            .await?;

            // Re-running the exact guarded reversal closure from reverse_due_space_actions must be a no-op.
            let rev_event = json!({
                "$type": EVT_REVERSE_TAKEDOWN,
                "comment": "[SCHEDULED_REVERSAL] Reverting action as originally scheduled",
            });
            let outcome = commit_space_transition_opt(&pool, &tenant, &subject, None, |cur| {
                let still_due = cur.is_some_and(|c| {
                    c.takendown
                        && c.suspend_until
                            .as_deref()
                            .is_some_and(|t| t <= now.as_str())
                });
                if !still_due {
                    return Ok(None);
                }
                compute_space_transition(cur, &tenant, &subject, &rev_event, &tenant, &now)
                    .map(Some)
            })
            .await?;
            assert!(outcome.is_none());

            let client = pool.get().await?;
            let takendown: bool = client
                .query_one(
                    "SELECT takendown FROM rsky_mod.space_subject_status WHERE tenant_did = $1 AND subject_key = $2",
                    &[&tenant, &subject.canonical_key()],
                )
                .await?
                .get(0);
            assert!(takendown, "permanent ban must remain active");
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_queue_router_waits_for_in_flight_tx_and_materializes_after_commit() -> TestResult
        {
            let _guard = QUEUE_ROUTER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let mut conn_a = pool.get().await?;
            let conn_b = pool.get().await?;
            let mut conn_c = pool.get().await?;
            let now = t0()?.to_rfc3339();

            let base_id: i32 = conn_b
                .query_one(
                    "SELECT COALESCE(max(id), 0) FROM public.moderation_event",
                    &[],
                )
                .await?
                .get(0);
            sql::set_job_cursor(&**conn_b, sql::QUEUE_ROUTER_JOB, &base_id.to_string()).await?;

            // Conn A starts a transaction and inserts an uncommitted report event (id = N).
            let tx_a = conn_a.transaction().await?;
            let did_a = uniq("qrtxa");
            let id_a: i32 = tx_a
                .query_one(
                    r#"INSERT INTO public.moderation_event (action, "subjectType", "subjectDid", "createdAt", "createdBy", meta)
VALUES ('tools.ozone.moderation.defs#modEventReport', 'com.atproto.admin.defs#repoRef', $1, $2, 'did:plc:reportera', '{"reportType":"com.atproto.moderation.defs#reasonSpam"}'::jsonb)
RETURNING id"#,
                    &[&did_a, &now],
                )
                .await?
                .get(0);

            // Conn B inserts and commits a higher-id report event (id = N + 1) while A is in flight.
            let did_b = uniq("qrtxb");
            let id_b: i32 = conn_b
                .query_one(
                    r#"INSERT INTO public.moderation_event (action, "subjectType", "subjectDid", "createdAt", "createdBy", meta)
VALUES ('tools.ozone.moderation.defs#modEventReport', 'com.atproto.admin.defs#repoRef', $1, $2, 'did:plc:reporterb', '{"reportType":"com.atproto.moderation.defs#reasonSpam"}'::jsonb)
RETURNING id"#,
                    &[&did_b, &now],
                )
                .await?
                .get(0);
            assert!(id_b > id_a);

            // Queue router must NOT materialize N+1 or jump cursor past N while tx_a is uncommitted.
            let tx_c1 = conn_c.transaction().await?;
            let _ = sql::advance_queue_router_cursor(&*tx_c1, &now, 100).await?;
            tx_c1.commit().await?;
            let cursor_mid = sql::get_job_cursor(&**conn_b, sql::QUEUE_ROUTER_JOB)
                .await?
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(0);
            assert!(
                cursor_mid < id_a,
                "cursor {cursor_mid} must stay behind in-flight event {id_a}"
            );
            let seen_mid: i64 = conn_b
                .query_one(
                    r#"SELECT count(*) FROM public.report WHERE "eventId" = ANY($1)"#,
                    &[&vec![id_a, id_b]],
                )
                .await?
                .get(0);
            assert_eq!(seen_mid, 0);

            // Commit tx_a; sibling parallel tests can temporarily pin cluster-wide
            // pg_snapshot_xmin, so poll briefly until the snapshot advances past tx_a/tx_b.
            tx_a.commit().await?;
            let mut seen_after: i64 = 0;
            for _ in 0..100 {
                let tx_c2 = conn_c.transaction().await?;
                let _ = sql::advance_queue_router_cursor(&*tx_c2, &now, 100).await?;
                tx_c2.commit().await?;
                seen_after = conn_b
                    .query_one(
                        r#"SELECT count(*) FROM public.report WHERE "eventId" = ANY($1)"#,
                        &[&vec![id_a, id_b]],
                    )
                    .await?
                    .get(0);
                if seen_after == 2 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert_eq!(seen_after, 2);
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_queue_router_materializes_frozen_tuple_with_wraparound_safe_xmin() -> TestResult
        {
            let _guard = QUEUE_ROUTER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let mut client = pool.get().await?;
            let frozen_ok: bool = client
                .query_one(
                    "SELECT age('2'::xid) > age(((pg_snapshot_xmin(pg_current_snapshot())::text::bigint) & 4294967295)::text::xid)",
                    &[],
                )
                .await?
                .get(0);
            assert!(
                frozen_ok,
                "frozen xmin=2 must always compare older than snapshot xmin"
            );

            let now = t0()?.to_rfc3339();
            let base_id: i32 = client
                .query_one(
                    "SELECT COALESCE(max(id), 0) FROM public.moderation_event",
                    &[],
                )
                .await?
                .get(0);
            sql::set_job_cursor(&**client, sql::QUEUE_ROUTER_JOB, &base_id.to_string()).await?;
            let did = uniq("qrfrozen");
            let event_id: i32 = client
                .query_one(
                    r#"INSERT INTO public.moderation_event (action, "subjectType", "subjectDid", "createdAt", "createdBy", meta)
VALUES ('tools.ozone.moderation.defs#modEventReport', 'com.atproto.admin.defs#repoRef', $1, $2, 'did:plc:reporterf', '{"reportType":"com.atproto.moderation.defs#reasonSpam"}'::jsonb)
RETURNING id"#,
                    &[&did, &now],
                )
                .await?
                .get(0);
            // Sibling parallel tests can temporarily pin cluster-wide pg_snapshot_xmin,
            // preventing VACUUM FREEZE from freezing the row until they commit.
            let mut exists = false;
            for _ in 0..100 {
                client
                    .batch_execute("VACUUM FREEZE public.moderation_event")
                    .await?;
                let tx = client.transaction().await?;
                let _ = sql::advance_queue_router_cursor(&*tx, &now, 100).await?;
                tx.commit().await?;
                exists = client
                    .query_one(
                        r#"SELECT EXISTS(SELECT 1 FROM public.report WHERE "eventId" = $1)"#,
                        &[&event_id],
                    )
                    .await?
                    .get(0);
                if exists {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert!(
                exists,
                "frozen report event {event_id} must be materialized"
            );
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_queue_router_handles_out_of_order_xid_and_anti_livelock_with_index(
        ) -> TestResult {
            let _guard = QUEUE_ROUTER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let mut conn_a = pool.get().await?;
            let mut conn_b = pool.get().await?;
            let mut conn_c = pool.get().await?;

            let now = t0()?.to_rfc3339();
            let base_id: i32 = conn_c
                .query_one(
                    "SELECT COALESCE(max(id), 0) FROM public.moderation_event",
                    &[],
                )
                .await?
                .get(0);
            sql::set_job_cursor(&**conn_c, sql::QUEUE_ROUTER_JOB, &base_id.to_string()).await?;

            // Force older xid in tx_a and younger xid in tx_b via pg_current_xact_id().
            let tx_a = conn_a.transaction().await?;
            let _xid_a: String = tx_a
                .query_one("SELECT pg_current_xact_id()::text", &[])
                .await?
                .get(0);
            let tx_b = conn_b.transaction().await?;
            let _xid_b: String = tx_b
                .query_one("SELECT pg_current_xact_id()::text", &[])
                .await?
                .get(0);

            let did_b = uniq("qrooo_b");
            let did_a = uniq("qrooo_a");
            // Younger tx_b allocates the LOWER serial id first, and stays open.
            let id_b: i32 = tx_b
                .query_one(
                    r#"INSERT INTO public.moderation_event (action, "subjectType", "subjectDid", "createdAt", "createdBy", meta)
VALUES ('tools.ozone.moderation.defs#modEventReport', 'com.atproto.admin.defs#repoRef', $1, $2, 'did:plc:repb', '{"reportType":"com.atproto.moderation.defs#reasonSpam"}'::jsonb)
RETURNING id"#,
                    &[&did_b, &now],
                )
                .await?
                .get(0);
            // Older tx_a allocates the HIGHER serial id second, and commits FIRST.
            let id_a: i32 = tx_a
                .query_one(
                    r#"INSERT INTO public.moderation_event (action, "subjectType", "subjectDid", "createdAt", "createdBy", meta)
VALUES ('tools.ozone.moderation.defs#modEventReport', 'com.atproto.admin.defs#repoRef', $1, $2, 'did:plc:repa', '{"reportType":"com.atproto.moderation.defs#reasonSpam"}'::jsonb)
RETURNING id"#,
                    &[&did_a, &now],
                )
                .await?
                .get(0);
            assert!(id_b < id_a, "expected id_b ({id_b}) < id_a ({id_a})");
            tx_a.commit().await?;

            // Router sees committed older tx_a (id_a) and advances cursor to id_a while tx_b is still open.
            // Poll briefly in case an unrelated parallel test temporarily pins cluster-wide pg_snapshot_xmin.
            let mut cursor_after_r1: i32 = 0;
            for _ in 0..100 {
                let tx_r1 = conn_c.transaction().await?;
                let _ = sql::advance_queue_router_cursor(&*tx_r1, &now, 100).await?;
                tx_r1.commit().await?;
                cursor_after_r1 = sql::get_job_cursor(&**conn_c, sql::QUEUE_ROUTER_JOB)
                    .await?
                    .ok_or("missing cursor")?
                    .parse()?;
                if cursor_after_r1 >= id_a {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert!(
                cursor_after_r1 >= id_a,
                "cursor {cursor_after_r1} must advance to at least id_a ({id_a})"
            );

            // Now younger tx_b commits with id_b < cursor_after_r1.
            tx_b.commit().await?;

            let mut materialized = false;
            for _ in 0..40 {
                let tx_r2 = conn_c.transaction().await?;
                let _ = sql::advance_queue_router_cursor(&*tx_r2, &now, 100).await?;
                tx_r2.commit().await?;
                let exists: bool = conn_c
                    .query_one(
                        r#"SELECT EXISTS(SELECT 1 FROM public.report WHERE "eventId" = $1)"#,
                        &[&id_b],
                    )
                    .await?
                    .get(0);
                if exists {
                    materialized = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert!(
                materialized,
                "out-of-order id_b ({id_b}) committed after cursor ({cursor_after_r1}) must be materialized"
            );
            let cursor_after_r2: i32 = sql::get_job_cursor(&**conn_c, sql::QUEUE_ROUTER_JOB)
                .await?
                .ok_or("missing cursor")?
                .parse()?;
            assert!(
                cursor_after_r2 >= cursor_after_r1,
                "cursor must advance monotonically ({cursor_after_r2} < {cursor_after_r1})"
            );

            // Anti-livelock: insert 120 reports (> QUEUE_ROUTER_BATCH=100) and verify all materialize
            // across consecutive runs without getting stuck in the lookback window.
            let mut bulk_ids = Vec::with_capacity(120);
            for i in 0..120 {
                let did = format!("did:plc:qrbulk{:06}{i:03}", std::process::id() % 100_000);
                let id: i32 = conn_c
                    .query_one(
                        r#"INSERT INTO public.moderation_event (action, "subjectType", "subjectDid", "createdAt", "createdBy", meta)
VALUES ('tools.ozone.moderation.defs#modEventReport', 'com.atproto.admin.defs#repoRef', $1, $2, 'did:plc:repbulk', '{"reportType":"com.atproto.moderation.defs#reasonSpam"}'::jsonb)
RETURNING id"#,
                        &[&did, &now],
                    )
                    .await?
                    .get(0);
                bulk_ids.push(id);
            }
            for _ in 0..40 {
                let tx_b_run = conn_c.transaction().await?;
                let _ = sql::advance_queue_router_cursor(&*tx_b_run, &now, 100).await?;
                tx_b_run.commit().await?;
                let count: i64 = conn_c
                    .query_one(
                        r#"SELECT count(*) FROM public.report WHERE "eventId" = ANY($1)"#,
                        &[&bulk_ids],
                    )
                    .await?
                    .get(0);
                if count == 120 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let bulk_count: i64 = conn_c
                .query_one(
                    r#"SELECT count(*) FROM public.report WHERE "eventId" = ANY($1)"#,
                    &[&bulk_ids],
                )
                .await?
                .get(0);
            assert_eq!(
                bulk_count, 120,
                "all 120 bulk reports must materialize without livelock"
            );

            // Verify EXPLAIN (ANALYZE, BUFFERS) runs cleanly on the lookback query.
            let explain_rows = conn_c
                .query(
                    r#"EXPLAIN (ANALYZE, BUFFERS)
SELECT id, "createdBy", "subjectDid", "subjectUri", meta
FROM public.moderation_event me
WHERE me.action = 'tools.ozone.moderation.defs#modEventReport'
  AND ($1::int IS NULL OR me.id > GREATEST(0, $1::int - $2::int))
  AND age(me.xmin) > age(((pg_snapshot_xmin(pg_current_snapshot())::text::bigint) & 4294967295)::text::xid)
  AND NOT EXISTS (SELECT 1 FROM public.report r WHERE r."eventId" = me.id)
ORDER BY me.id ASC
LIMIT 100"#,
                    &[&cursor_after_r2, &sql::QUEUE_ROUTER_LOOKBACK_IDS],
                )
                .await?;
            assert!(!explain_rows.is_empty());
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_event_reverser_skips_public_suspension_escalated_to_permanent() -> TestResult {
            let _guard = REVERSER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let h = host(&pool, clock.clone()).await?;
            let did = uniq("pubesc");
            let subj = ModSubject::Account(Did::parse(did.clone())?);
            let raw = json!({"$type": "com.atproto.admin.defs#repoRef", "did": did});

            // Temporary 1h suspension.
            h.emit_event(
                &VerifiedCaller::LegacyBasicAdmin,
                EmitEventCmd::new(
                    json!({
                        "$type": "tools.ozone.moderation.defs#modEventTakedown",
                        "durationInHours": 1,
                    }),
                    subj.clone(),
                    raw.clone(),
                    Did::parse(LABELER)?,
                    Vec::new(),
                    None,
                    None,
                )?,
            )
            .await?;

            // Advance past expiry, then simulate an escalation to permanent takedown
            // (suspendUntil cleared to NULL) before the reversal transaction acquires the lock.
            clock.advance(chrono::Duration::hours(2));
            let now = clock.now_iso_ms();
            let client = pool.get().await?;
            client
                .execute(
                    r#"UPDATE public.moderation_subject_status SET "suspendUntil" = NULL WHERE did = $1 AND "recordPath" = ''"#,
                    &[&did],
                )
                .await?;

            // Reversal with the EventReverser precondition must skip and insert zero events.
            let res = h
                .execute_system_emit_event_if(
                    EmitEventCmd::new_system_reversal(
                        json!({
                            "$type": "tools.ozone.moderation.defs#modEventReverseTakedown",
                            "comment": "automated reversal",
                        }),
                        subj,
                        raw,
                        Did::parse(LABELER)?,
                        Vec::new(),
                    )?,
                    |cur| {
                        cur.is_some_and(|st| {
                            st.takendown
                                && st
                                    .suspend_until
                                    .as_deref()
                                    .is_some_and(|u| u <= now.as_str())
                        })
                    },
                )
                .await?;
            assert!(
                res.is_none(),
                "escalated permanent takedown must not be reversed"
            );

            let still_td: bool = client
                .query_one(
                    r#"SELECT takendown FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = ''"#,
                    &[&did],
                )
                .await?
                .get(0);
            assert!(still_td);

            let rev_events: i64 = client
                .query_one(
                    r#"SELECT count(*) FROM public.moderation_event WHERE "subjectDid" = $1 AND action = 'tools.ozone.moderation.defs#modEventReverseTakedown'"#,
                    &[&did],
                )
                .await?
                .get(0);
            assert_eq!(
                rev_events, 0,
                "no reversal event row may be inserted on skipped precondition"
            );
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires-postgres"]
        async fn pg_push_exhausted_count_increments_at_max_attempts() -> TestResult {
            let _guard = PUSHER_TEST_LOCK.lock().await;
            let pool = pool()?;
            let clock = Arc::new(FakeClock::new(t0()?));
            let client = pool.get().await?;
            let before = sql::count_exhausted_push_events(&**client).await?;

            let did = uniq("exhaust");
            let id: i32 = client
                .query_one(
                    r#"INSERT INTO public.repo_push_event ("eventType", "subjectDid", "takedownRef", attempts)
VALUES ('pds_takedown', $1, 'BSKY-TAKEDOWN-EXH', $2) RETURNING id"#,
                    &[&did, &(sql::PUSH_MAX_ATTEMPTS - 1)],
                )
                .await?
                .get(0);
            let marked = sql::mark_repo_push_failed(
                &**client,
                id,
                Some("BSKY-TAKEDOWN-EXH"),
                sql::PUSH_MAX_ATTEMPTS - 1,
                clock.now(),
            )
            .await?;
            assert!(marked);

            let after = sql::count_exhausted_push_events(&**client).await?;
            assert_eq!(after.repo, before.repo + 1);
            assert_eq!(after.total(), before.total() + 1);
            Ok(())
        }
    }
}
