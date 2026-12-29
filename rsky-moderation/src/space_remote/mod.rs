#[cfg(feature = "postgres")]
pub mod outbox_worker;

use crate::clock::Clock;
use async_trait::async_trait;
use rsky_moderation_core::{Did, ModError, ModSubject, SpaceRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LabelerCallError {
    #[error("labeler OAuth session invalid")]
    SessionInvalid,
    #[error("space forbids labeler")]
    SpaceForbidden,
    #[error("record already exists")]
    AlreadyExists,
    #[error("record not found")]
    NotFound,
    #[error("upstream blob exceeds size limit")]
    TooLarge,
    #[error("transient upstream error: {0}")]
    Transient(String),
    #[error("permanent upstream error: {0}")]
    Permanent(String),
}

impl LabelerCallError {
    pub fn error_class(&self) -> &'static str {
        match self {
            Self::SessionInvalid => "session_invalid",
            Self::SpaceForbidden => "space_forbidden",
            Self::AlreadyExists => "already_exists",
            Self::NotFound => "not_found",
            Self::TooLarge => "too_large",
            Self::Transient(_) => "transient",
            Self::Permanent(_) => "permanent",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientAttestation {
    pub assertion: String,
    pub client_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceCreateRecord {
    pub space: String,
    pub collection: String,
    pub rkey: String,
    pub record: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpacePutRecord {
    pub space: String,
    pub collection: String,
    pub rkey: String,
    pub record: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceDeleteRecord {
    pub space: String,
    pub collection: String,
    pub rkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceGetRecord {
    pub space: String,
    pub repo: String,
    pub collection: String,
    pub rkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceGetBlob {
    pub space: String,
    pub repo: String,
    pub cid: String,
    #[serde(default)]
    pub max_bytes: usize,
    #[serde(default)]
    pub subject_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceGetVideo {
    pub space: String,
    pub repo: String,
    pub cid: String,
    pub subject_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceVideo {
    pub playlist: String,
    pub thumbnail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlobIntegrity {
    /// Raw bytes from an untrusted host (e.g. a user PDS): `validate_space_blob`
    /// MUST verify `verify_raw_cid_sha256(expected_cid, &bytes)`.
    #[default]
    RawCid,
    /// Transformed media already CID-verified upstream by a trusted proxy:
    /// `validate_space_blob` skips raw SHA-256 CID verification while still enforcing
    /// size limits, MIME allowlist, snapshot CID membership, and response security headers.
    TrustedProxyTransformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceBlob {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub integrity: BlobIntegrity,
}

impl SpaceBlob {
    pub fn raw(bytes: Vec<u8>, content_type: String) -> Self {
        Self {
            bytes,
            content_type,
            integrity: BlobIntegrity::RawCid,
        }
    }

    pub fn trusted_proxy_transformed(bytes: Vec<u8>, content_type: String) -> Self {
        Self {
            bytes,
            content_type,
            integrity: BlobIntegrity::TrustedProxyTransformed,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRecordOutput {
    pub uri: String,
    pub cid: String,
}

#[async_trait]
pub trait LabelerXrpcClient: Send + Sync {
    async fn get_delegation_token(
        &self,
        labeler_did: &Did,
        space: &SpaceRef,
    ) -> Result<String, LabelerCallError>;

    async fn get_client_attestation(
        &self,
        aud: &str,
    ) -> Result<ClientAttestation, LabelerCallError>;

    async fn space_create_record(
        &self,
        labeler_did: &Did,
        req: SpaceCreateRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError>;

    async fn space_put_record(
        &self,
        labeler_did: &Did,
        req: SpacePutRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError>;

    async fn space_delete_record(
        &self,
        labeler_did: &Did,
        req: SpaceDeleteRecord,
    ) -> Result<(), LabelerCallError>;

    async fn space_get_record(
        &self,
        labeler_did: &Did,
        req: SpaceGetRecord,
    ) -> Result<Option<Value>, LabelerCallError>;

    async fn space_get_blob(
        &self,
        labeler_did: &Did,
        req: SpaceGetBlob,
    ) -> Result<Option<SpaceBlob>, LabelerCallError>;

    /// Streaming links for a video blob. Hosts whose video is only reachable
    /// as a plain blob keep this default and serve it through `space_get_blob`.
    async fn space_get_video(
        &self,
        _labeler_did: &Did,
        _req: SpaceGetVideo,
    ) -> Result<Option<SpaceVideo>, LabelerCallError> {
        Ok(None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReporterStanding {
    Verified,
    CidCapabilityRequired,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportRateLimit {
    pub max_requests: usize,
    pub window_secs: i64,
    pub max_tracked_reporters: usize,
}

impl Default for ReportRateLimit {
    fn default() -> Self {
        Self {
            max_requests: 30,
            window_secs: 60,
            max_tracked_reporters: 10_000,
        }
    }
}

/// Decides whether `reporter` has standing to report `subject`. Implementations
/// must answer identically for subjects that do not exist and subjects the
/// reporter cannot see.
#[async_trait]
pub trait ReporterAccessChecker: Send + Sync {
    async fn can_report(
        &self,
        reporter: &Did,
        subject: &ModSubject,
        is_appeal: bool,
    ) -> Result<ReporterStanding, ModError>;
}

fn space_ref(space_uri: &str) -> Result<SpaceRef, LabelerCallError> {
    SpaceRef::parse(space_uri)
        .map_err(|e| LabelerCallError::Permanent(format!("invalid space uri: {e}")))
}

/// Protocol-native adapter: writes and reads space records through a
/// `LabelerXrpcClient`, refusing to write unless the labeler currently holds a
/// well-formed, unexpired delegation for the target space.
pub struct RemoteAtprotoSpaceAdapter {
    inner: Arc<dyn LabelerXrpcClient>,
    labeler_did: Did,
    clock: Arc<dyn Clock>,
}

impl RemoteAtprotoSpaceAdapter {
    pub fn new(inner: Arc<dyn LabelerXrpcClient>, labeler_did: Did, clock: Arc<dyn Clock>) -> Self {
        Self {
            inner,
            labeler_did,
            clock,
        }
    }

    pub fn labeler_did(&self) -> &Did {
        &self.labeler_did
    }

    async fn ensure_delegation(
        &self,
        labeler_did: &Did,
        space: &SpaceRef,
    ) -> Result<(), LabelerCallError> {
        let token = self.inner.get_delegation_token(labeler_did, space).await?;
        let decoded =
            rsky_space::credential::decode(&token).map_err(|_| LabelerCallError::SessionInvalid)?;
        if decoded.header.typ != rsky_space::credential::DELEGATION_TYP
            || decoded.claims.iss != labeler_did.as_str()
        {
            return Err(LabelerCallError::SessionInvalid);
        }
        let names_space = match (
            rsky_space::space_id::SpaceId::parse(&decoded.claims.sub),
            rsky_space::space_id::SpaceId::parse(&space.to_string()),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => decoded.claims.sub == space.to_string(),
        };
        if !names_space {
            return Err(LabelerCallError::SpaceForbidden);
        }
        let now = u64::try_from(self.clock.now_unix_secs()).unwrap_or(0);
        if now.saturating_sub(rsky_space::credential::CLOCK_SKEW_SEC) >= decoded.claims.exp {
            return Err(LabelerCallError::SessionInvalid);
        }
        Ok(())
    }
}

#[async_trait]
impl LabelerXrpcClient for RemoteAtprotoSpaceAdapter {
    async fn get_delegation_token(
        &self,
        labeler_did: &Did,
        space: &SpaceRef,
    ) -> Result<String, LabelerCallError> {
        self.inner.get_delegation_token(labeler_did, space).await
    }

    async fn get_client_attestation(
        &self,
        aud: &str,
    ) -> Result<ClientAttestation, LabelerCallError> {
        self.inner.get_client_attestation(aud).await
    }

    async fn space_create_record(
        &self,
        labeler_did: &Did,
        req: SpaceCreateRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        self.ensure_delegation(labeler_did, &space_ref(&req.space)?)
            .await?;
        self.inner.space_create_record(labeler_did, req).await
    }

    async fn space_put_record(
        &self,
        labeler_did: &Did,
        req: SpacePutRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        self.ensure_delegation(labeler_did, &space_ref(&req.space)?)
            .await?;
        self.inner.space_put_record(labeler_did, req).await
    }

    async fn space_delete_record(
        &self,
        labeler_did: &Did,
        req: SpaceDeleteRecord,
    ) -> Result<(), LabelerCallError> {
        self.ensure_delegation(labeler_did, &space_ref(&req.space)?)
            .await?;
        self.inner.space_delete_record(labeler_did, req).await
    }

    async fn space_get_record(
        &self,
        labeler_did: &Did,
        req: SpaceGetRecord,
    ) -> Result<Option<Value>, LabelerCallError> {
        self.inner.space_get_record(labeler_did, req).await
    }

    async fn space_get_blob(
        &self,
        labeler_did: &Did,
        req: SpaceGetBlob,
    ) -> Result<Option<SpaceBlob>, LabelerCallError> {
        let blob = self.inner.space_get_blob(labeler_did, req).await?;
        Ok(blob.map(|mut b| {
            b.integrity = BlobIntegrity::RawCid;
            b
        }))
    }

    async fn space_get_video(
        &self,
        labeler_did: &Did,
        req: SpaceGetVideo,
    ) -> Result<Option<SpaceVideo>, LabelerCallError> {
        self.inner.space_get_video(labeler_did, req).await
    }
}

const NO_SPACE_ACCESS: &str = "caller does not have access to this space";

/// Reporter-standing gate for space reports. Standing is decided before any
/// hydration so an unauthorized reporter can never trigger a fetch, and the
/// refusal is identical whether or not the subject exists.
pub struct SpaceReportGate {
    checker: Arc<dyn ReporterAccessChecker>,
    hydrator: Option<(Arc<dyn LabelerXrpcClient>, Did)>,
    clock: Arc<dyn Clock>,
    rate_limit: ReportRateLimit,
    report_windows: Mutex<HashMap<String, VecDeque<i64>>>,
}

impl SpaceReportGate {
    pub fn new(
        checker: Arc<dyn ReporterAccessChecker>,
        hydrator: Option<(Arc<dyn LabelerXrpcClient>, Did)>,
    ) -> Self {
        Self::with_clock_and_rate_limit(
            checker,
            hydrator,
            Arc::new(crate::clock::SystemClock),
            ReportRateLimit::default(),
        )
    }

    pub fn with_clock_and_rate_limit(
        checker: Arc<dyn ReporterAccessChecker>,
        hydrator: Option<(Arc<dyn LabelerXrpcClient>, Did)>,
        clock: Arc<dyn Clock>,
        rate_limit: ReportRateLimit,
    ) -> Self {
        Self {
            checker,
            hydrator,
            clock,
            rate_limit,
            report_windows: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn hydrator(&self) -> Option<(&Arc<dyn LabelerXrpcClient>, &Did)> {
        self.hydrator.as_ref().map(|(c, d)| (c, d))
    }

    fn check_rate_limit(&self, reporter: &Did) -> Result<(), ModError> {
        if self.rate_limit.max_requests == 0 || self.rate_limit.max_tracked_reporters == 0 {
            return Err(ModError::RateLimited(
                "too many space reports; try again later".to_owned(),
            ));
        }
        let now = self.clock.now_unix_secs();
        let cutoff = now.saturating_sub(self.rate_limit.window_secs);
        let mut windows = self
            .report_windows
            .lock()
            .map_err(|_| ModError::Internal("report rate limiter unavailable".to_owned()))?;

        if let Some(bucket) = windows.get_mut(reporter.as_str()) {
            while bucket.front().is_some_and(|&ts| ts <= cutoff) {
                bucket.pop_front();
            }
            if bucket.len() >= self.rate_limit.max_requests {
                return Err(ModError::RateLimited(
                    "too many space reports; try again later".to_owned(),
                ));
            }
            bucket.push_back(now);
            return Ok(());
        }

        if windows.len() >= self.rate_limit.max_tracked_reporters {
            windows.retain(|_, bucket| {
                while bucket.front().is_some_and(|&ts| ts <= cutoff) {
                    bucket.pop_front();
                }
                !bucket.is_empty()
            });
            if windows.len() >= self.rate_limit.max_tracked_reporters {
                if let Some(oldest_key) = windows
                    .iter()
                    .min_by_key(|(_, bucket)| bucket.back().copied().unwrap_or(i64::MIN))
                    .map(|(k, _)| k.clone())
                {
                    windows.remove(&oldest_key);
                }
            }
        }

        let mut bucket = VecDeque::with_capacity(self.rate_limit.max_requests.min(32));
        bucket.push_back(now);
        windows.insert(reporter.as_str().to_owned(), bucket);
        Ok(())
    }

    pub async fn admit(
        &self,
        reporter: &Did,
        subject: &ModSubject,
        reason_type: &str,
    ) -> Result<Option<Value>, ModError> {
        if !subject.is_space() {
            return Err(ModError::InvalidRequest(
                "space report gate requires a space subject".to_owned(),
            ));
        }
        self.check_rate_limit(reporter)?;
        let is_appeal = rsky_moderation_core::ozone_sm::is_appeal_report(Some(reason_type));
        let standing = self
            .checker
            .can_report(reporter, subject, is_appeal)
            .await
            .map_err(|e| match e {
                ModError::Unavailable(_) | ModError::Internal(_) => {
                    ModError::Unavailable("reporter access check unavailable".to_owned())
                }
                _ => ModError::Forbidden(NO_SPACE_ACCESS.to_owned()),
            })?;
        match standing {
            ReporterStanding::Denied => Err(ModError::Forbidden(NO_SPACE_ACCESS.to_owned())),
            ReporterStanding::Verified => {
                let Some((client, labeler_did)) = &self.hydrator else {
                    return Ok(None);
                };
                let ModSubject::SpaceRecord {
                    space,
                    author,
                    collection,
                    rkey,
                    ..
                } = subject
                else {
                    return Ok(None);
                };
                let req = SpaceGetRecord {
                    space: space.to_string(),
                    repo: author.to_string(),
                    collection: collection.to_string(),
                    rkey: rkey.to_string(),
                };
                match client.space_get_record(labeler_did, req).await {
                    Ok(snapshot) => Ok(snapshot),
                    Err(err) => {
                        tracing::warn!(
                            tenant_did = %labeler_did,
                            error_class = err.error_class(),
                            "space record hydration failed; proceeding without snapshot"
                        );
                        Ok(None)
                    }
                }
            }
            ReporterStanding::CidCapabilityRequired => {
                let ModSubject::SpaceRecord {
                    space,
                    author,
                    collection,
                    rkey,
                    cid: Some(reported_cid),
                } = subject
                else {
                    return Err(ModError::Forbidden(NO_SPACE_ACCESS.to_owned()));
                };
                let reported_cid = reported_cid.trim();
                if reported_cid.is_empty() {
                    return Err(ModError::Forbidden(NO_SPACE_ACCESS.to_owned()));
                }
                let Some((client, labeler_did)) = &self.hydrator else {
                    return Err(ModError::Forbidden(NO_SPACE_ACCESS.to_owned()));
                };
                let req = SpaceGetRecord {
                    space: space.to_string(),
                    repo: author.to_string(),
                    collection: collection.to_string(),
                    rkey: rkey.to_string(),
                };
                match client.space_get_record(labeler_did, req).await {
                    Ok(Some(snapshot)) => {
                        let hydrated_cid = snapshot
                            .get("cid")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|c| !c.is_empty());
                        if hydrated_cid == Some(reported_cid) {
                            Ok(Some(snapshot))
                        } else {
                            tracing::warn!(
                                tenant_did = %labeler_did,
                                reason = "cid_mismatch",
                                "space record cid capability check failed"
                            );
                            Err(ModError::Forbidden(NO_SPACE_ACCESS.to_owned()))
                        }
                    }
                    Ok(None) => Err(ModError::Forbidden(NO_SPACE_ACCESS.to_owned())),
                    Err(err) => {
                        tracing::warn!(
                            tenant_did = %labeler_did,
                            error_class = err.error_class(),
                            "space record cid capability hydration failed"
                        );
                        Err(ModError::Forbidden(NO_SPACE_ACCESS.to_owned()))
                    }
                }
            }
        }
    }
}

#[cfg(feature = "postgres")]
pub struct SpacesRuntimeConfig {
    pub pool: deadpool_postgres::Pool,
    pub labeler_did: Did,
    pub clock: Arc<dyn Clock>,
    pub public_authorizer: Arc<dyn crate::authz::ModerationAuthorizer>,
    pub delegated_authorizer: Arc<dyn crate::authz::ModerationAuthorizer>,
    pub peer_mod_policy: crate::config::PeerModPolicy,
    pub reporter_checker: Arc<dyn ReporterAccessChecker>,
    pub labeler_client: Arc<dyn LabelerXrpcClient>,
    pub outbox_config: outbox_worker::OutboxWorkerConfig,
}

#[cfg(feature = "postgres")]
pub struct SpacesRuntime {
    pub authorizer: Arc<crate::authz::composite::CompositeAuthorizer>,
    pub report_gate: Arc<SpaceReportGate>,
    pub outbox_worker: Arc<outbox_worker::SpaceLabelOutboxWorker>,
}

#[cfg(feature = "postgres")]
impl SpacesRuntime {
    /// Builds a `SpacesRuntime` without an AppView takedown push client.
    ///
    /// Deployments with `OZONE_APPVIEW_PUSH_EVENTS=true` must call
    /// [`SpacesRuntime::build_with_appview_push`] with the configured AppView
    /// `PdsPushClient`; otherwise queued `appview_takedown` outbox items will
    /// settle immediately as `failed_permanent`.
    pub fn build(cfg: SpacesRuntimeConfig) -> Self {
        Self::build_with_appview_push(cfg, None)
    }

    /// Builds a `SpacesRuntime` with an optional AppView `PdsPushClient` wired
    /// into [`SpaceLabelOutboxWorker`](outbox_worker::SpaceLabelOutboxWorker)
    /// for durable space record takedown delivery.
    pub fn build_with_appview_push(
        cfg: SpacesRuntimeConfig,
        appview_push: Option<Arc<dyn crate::daemons::PdsPushClient>>,
    ) -> Self {
        let adapter = Arc::new(RemoteAtprotoSpaceAdapter::new(
            Arc::clone(&cfg.labeler_client),
            cfg.labeler_did.clone(),
            Arc::clone(&cfg.clock),
        ));
        let authorizer = Arc::new(crate::authz::composite::CompositeAuthorizer::new(
            cfg.public_authorizer,
            Some(cfg.delegated_authorizer),
            cfg.peer_mod_policy,
        ));
        let report_gate = Arc::new(SpaceReportGate::with_clock_and_rate_limit(
            cfg.reporter_checker,
            Some((cfg.labeler_client, cfg.labeler_did)),
            Arc::clone(&cfg.clock),
            ReportRateLimit::default(),
        ));
        let outbox_wakeup = Arc::new(tokio::sync::Notify::new());
        let mut worker = outbox_worker::SpaceLabelOutboxWorker::new(
            cfg.pool,
            adapter,
            cfg.clock,
            outbox_wakeup,
            cfg.outbox_config,
        );
        if let Some(av) = appview_push {
            worker = worker.with_appview_push(av);
        }
        let outbox_worker = Arc::new(worker);
        Self {
            authorizer,
            report_gate,
            outbox_worker,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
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

    struct FixedStandingChecker {
        standing: ReporterStanding,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl ReporterAccessChecker for FixedStandingChecker {
        async fn can_report(
            &self,
            _reporter: &Did,
            _subject: &ModSubject,
            _is_appeal: bool,
        ) -> Result<ReporterStanding, ModError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.standing)
        }
    }

    struct AlwaysAllowChecker;

    #[async_trait]
    impl ReporterAccessChecker for AlwaysAllowChecker {
        async fn can_report(
            &self,
            _reporter: &Did,
            _subject: &ModSubject,
            _is_appeal: bool,
        ) -> Result<ReporterStanding, ModError> {
            Ok(ReporterStanding::Verified)
        }
    }

    struct StubHydrator {
        calls: AtomicUsize,
        result: Mutex<Result<Option<Value>, LabelerCallError>>,
    }

    impl StubHydrator {
        fn ok(snapshot: Option<Value>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                result: Mutex::new(Ok(snapshot)),
            }
        }
    }

    #[async_trait]
    impl LabelerXrpcClient for StubHydrator {
        async fn get_delegation_token(
            &self,
            _: &Did,
            _: &SpaceRef,
        ) -> Result<String, LabelerCallError> {
            Err(LabelerCallError::Permanent("unused".to_owned()))
        }
        async fn get_client_attestation(
            &self,
            _: &str,
        ) -> Result<ClientAttestation, LabelerCallError> {
            Err(LabelerCallError::Permanent("unused".to_owned()))
        }
        async fn space_create_record(
            &self,
            _: &Did,
            _: SpaceCreateRecord,
        ) -> Result<CreateRecordOutput, LabelerCallError> {
            Err(LabelerCallError::Permanent("unused".to_owned()))
        }
        async fn space_put_record(
            &self,
            _: &Did,
            _: SpacePutRecord,
        ) -> Result<CreateRecordOutput, LabelerCallError> {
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
            _: SpaceGetRecord,
        ) -> Result<Option<Value>, LabelerCallError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let guard = self.result.lock().expect("stub lock");
            match &*guard {
                Ok(val) => Ok(val.clone()),
                Err(LabelerCallError::SessionInvalid) => Err(LabelerCallError::SessionInvalid),
                Err(LabelerCallError::SpaceForbidden) => Err(LabelerCallError::SpaceForbidden),
                Err(LabelerCallError::AlreadyExists) => Err(LabelerCallError::AlreadyExists),
                Err(LabelerCallError::NotFound) => Err(LabelerCallError::NotFound),
                Err(LabelerCallError::TooLarge) => Err(LabelerCallError::TooLarge),
                Err(LabelerCallError::Transient(m)) => Err(LabelerCallError::Transient(m.clone())),
                Err(LabelerCallError::Permanent(m)) => Err(LabelerCallError::Permanent(m.clone())),
            }
        }
        async fn space_get_blob(
            &self,
            _: &Did,
            _: SpaceGetBlob,
        ) -> Result<Option<SpaceBlob>, LabelerCallError> {
            Err(LabelerCallError::Permanent("unused".to_owned()))
        }
    }

    struct FailingHydrator(String);

    #[async_trait]
    impl LabelerXrpcClient for FailingHydrator {
        async fn get_delegation_token(
            &self,
            _: &Did,
            _: &SpaceRef,
        ) -> Result<String, LabelerCallError> {
            Err(LabelerCallError::Transient(self.0.clone()))
        }
        async fn get_client_attestation(
            &self,
            _: &str,
        ) -> Result<ClientAttestation, LabelerCallError> {
            Err(LabelerCallError::Transient(self.0.clone()))
        }
        async fn space_create_record(
            &self,
            _: &Did,
            _: SpaceCreateRecord,
        ) -> Result<CreateRecordOutput, LabelerCallError> {
            Err(LabelerCallError::Transient(self.0.clone()))
        }
        async fn space_put_record(
            &self,
            _: &Did,
            _: SpacePutRecord,
        ) -> Result<CreateRecordOutput, LabelerCallError> {
            Err(LabelerCallError::Transient(self.0.clone()))
        }
        async fn space_delete_record(
            &self,
            _: &Did,
            _: SpaceDeleteRecord,
        ) -> Result<(), LabelerCallError> {
            Err(LabelerCallError::Transient(self.0.clone()))
        }
        async fn space_get_record(
            &self,
            _: &Did,
            _: SpaceGetRecord,
        ) -> Result<Option<Value>, LabelerCallError> {
            Err(LabelerCallError::Transient(self.0.clone()))
        }
        async fn space_get_blob(
            &self,
            _: &Did,
            _: SpaceGetBlob,
        ) -> Result<Option<SpaceBlob>, LabelerCallError> {
            Err(LabelerCallError::Transient(self.0.clone()))
        }
    }

    #[test]
    fn report_gate_admit_redacts_space_uri_and_upstream_url_from_logs() -> Result<(), ModError> {
        let labeler_did = Did::parse("did:plc:labelerredact000000001")?;
        let reporter_did = Did::parse("did:plc:reporterredact00000001")?;
        let author_did = "did:plc:secretauthor0000000001";
        let space_uri = "at:space/did:plc:secretspace00000000001/app.example.space/private";
        let subject_key = format!("{space_uri}/{author_did}/app.bsky.feed.post/3ksecret0001");
        let subject = ModSubject::parse_record_uri(&subject_key, None)?;
        let upstream_url =
            "https://internal-pds.secret.local:8443/xrpc/com.atproto.space.getRecord";

        let gate = SpaceReportGate::new(
            Arc::new(AlwaysAllowChecker),
            Some((
                Arc::new(FailingHydrator(format!(
                    "GET {upstream_url} failed for {subject_key} by {author_did}"
                ))),
                labeler_did.clone(),
            )),
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let sub = Arc::new(CaptureSubscriber::default());
        let snapshot = tracing::subscriber::with_default(Arc::clone(&sub), || {
            rt.block_on(gate.admit(
                &reporter_did,
                &subject,
                "com.atproto.moderation.defs#reasonSpam",
            ))
        })?;
        assert!(snapshot.is_none());

        let events = sub.events.lock().expect("lock");
        assert_eq!(events.len(), 1);
        let (level, fields) = &events[0];
        assert_eq!(*level, Level::WARN);
        let rendered = format!("{fields:?}");
        assert!(rendered.contains("tenant_did"));
        assert!(rendered.contains("transient"));
        for forbidden in [
            "at:space/",
            space_uri,
            &subject_key,
            author_did,
            upstream_url,
            "secretspace",
            "secretauthor",
            "internal-pds.secret.local",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "leaked forbidden token `{forbidden}` in {rendered}"
            );
        }
        Ok(())
    }

    #[test]
    fn cid_capability_standing_verifies_cid_and_redacts_logs() -> Result<(), ModError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let labeler_did = Did::parse("did:plc:labelercidcap000000001")?;
        let reporter_did = Did::parse("did:plc:reportercidcap00000001")?;
        let author_did = Did::parse("did:plc:secretauthor0000000002")?;
        let space_uri = "at:space/did:plc:secretspace00000000002/app.example.space/friends";
        let space =
            SpaceRef::parse(space_uri).map_err(|e| ModError::InvalidRequest(e.to_string()))?;
        let record_uri = format!("{space_uri}/{author_did}/app.bsky.feed.post/3kcidcap0001");
        let good_cid = "bafyreigoodcid00000000000000000001";
        let wrong_cid = "bafyreiwrongcid0000000000000000002";

        let hydrator = Arc::new(StubHydrator::ok(Some(serde_json::json!({
            "uri": record_uri,
            "cid": good_cid,
            "value": { "text": "private friends post" },
        }))));
        let checker = Arc::new(FixedStandingChecker {
            standing: ReporterStanding::CidCapabilityRequired,
            calls: AtomicUsize::new(0),
        });
        let gate = SpaceReportGate::with_clock_and_rate_limit(
            checker,
            Some((hydrator.clone(), labeler_did.clone())),
            Arc::new(crate::clock::FakeClock::new(
                chrono::DateTime::<chrono::Utc>::from_timestamp(1_700_000_000, 0).expect("ts"),
            )),
            ReportRateLimit {
                max_requests: 20,
                window_secs: 60,
                max_tracked_reporters: 10,
            },
        );

        let expected_err = ModError::Forbidden(NO_SPACE_ACCESS.to_owned());
        for rejected in [
            ModSubject::Space(space.clone()),
            ModSubject::SpaceMember {
                space,
                member: author_did.clone(),
            },
            ModSubject::parse_record_uri(&record_uri, None)?,
            ModSubject::parse_record_uri(&record_uri, Some("   ".to_owned()))?,
        ] {
            let err = rt.block_on(gate.admit(
                &reporter_did,
                &rejected,
                "com.atproto.moderation.defs#reasonSpam",
            ));
            assert_eq!(err, Err(expected_err.clone()));
        }
        assert_eq!(
            hydrator.calls.load(Ordering::SeqCst),
            0,
            "CID-less / non-record subjects must fail before calling space_get_record"
        );

        let valid_subject = ModSubject::parse_record_uri(&record_uri, Some(good_cid.to_owned()))?;
        let snap = rt.block_on(gate.admit(
            &reporter_did,
            &valid_subject,
            "com.atproto.moderation.defs#reasonSpam",
        ))?;
        assert_eq!(
            snap.as_ref()
                .and_then(|v| v.pointer("/cid"))
                .and_then(Value::as_str),
            Some(good_cid)
        );
        assert_eq!(hydrator.calls.load(Ordering::SeqCst), 1);

        let sub = Arc::new(CaptureSubscriber::default());
        let bad_cases: Vec<Result<Option<Value>, LabelerCallError>> = vec![
            Ok(Some(serde_json::json!({
                "uri": record_uri,
                "cid": wrong_cid,
                "value": { "text": "private friends post" },
            }))),
            Ok(Some(serde_json::json!({
                "uri": record_uri,
                "value": { "text": "missing cid" },
            }))),
            Ok(None),
            Err(LabelerCallError::SpaceForbidden),
            Err(LabelerCallError::Transient(format!(
                "https://secret-pds.local/getRecord?space={space_uri}&repo={author_did}"
            ))),
            Err(LabelerCallError::Permanent(format!(
                "permanent failure for {record_uri}"
            ))),
        ];
        for outcome in bad_cases {
            *hydrator.result.lock().expect("stub lock") = outcome;
            let err = tracing::subscriber::with_default(Arc::clone(&sub), || {
                rt.block_on(gate.admit(
                    &reporter_did,
                    &valid_subject,
                    "com.atproto.moderation.defs#reasonSpam",
                ))
            });
            assert_eq!(err, Err(expected_err.clone()));
        }

        let no_hydrator_gate = SpaceReportGate::new(
            Arc::new(FixedStandingChecker {
                standing: ReporterStanding::CidCapabilityRequired,
                calls: AtomicUsize::new(0),
            }),
            None,
        );
        assert_eq!(
            rt.block_on(no_hydrator_gate.admit(
                &reporter_did,
                &valid_subject,
                "com.atproto.moderation.defs#reasonSpam",
            )),
            Err(expected_err)
        );

        let rendered = format!("{:?}", sub.events.lock().expect("lock"));
        assert!(rendered.contains("cid_mismatch"));
        for forbidden in [
            "at:space/",
            space_uri,
            &record_uri,
            author_did.as_str(),
            good_cid,
            wrong_cid,
            "secret-pds.local",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "leaked forbidden token `{forbidden}` in {rendered}"
            );
        }
        Ok(())
    }

    #[test]
    fn report_gate_rate_limit_blocks_upstream_and_bounds_tracked_reporters() -> Result<(), ModError>
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let clock = Arc::new(crate::clock::FakeClock::new(
            chrono::DateTime::<chrono::Utc>::from_timestamp(1_700_000_000, 0).expect("ts"),
        ));
        let checker = Arc::new(FixedStandingChecker {
            standing: ReporterStanding::CidCapabilityRequired,
            calls: AtomicUsize::new(0),
        });
        let labeler_did = Did::parse("did:plc:labelerratelim00000001")?;
        let r1 = Did::parse("did:plc:reporterlimit000000001")?;
        let r2 = Did::parse("did:plc:reporterlimit000000002")?;
        let r3 = Did::parse("did:plc:reporterlimit000000003")?;
        let record_uri = "at:space/did:plc:space0000000000000000001/app.example.space/skey/did:plc:author000000000000000001/app.bsky.feed.post/1";
        let cid = "bafyreilimitcid0000000000000001";
        let subject = ModSubject::parse_record_uri(record_uri, Some(cid.to_owned()))?;
        let hydrator = Arc::new(StubHydrator::ok(Some(serde_json::json!({
            "uri": record_uri,
            "cid": cid,
            "value": { "text": "ok" },
        }))));

        let gate = SpaceReportGate::with_clock_and_rate_limit(
            checker.clone(),
            Some((hydrator.clone(), labeler_did)),
            Arc::clone(&clock) as Arc<dyn Clock>,
            ReportRateLimit {
                max_requests: 2,
                window_secs: 60,
                max_tracked_reporters: 2,
            },
        );

        for _ in 0..2 {
            assert!(rt
                .block_on(gate.admit(&r1, &subject, "com.atproto.moderation.defs#reasonSpam"))
                .is_ok());
        }
        let limited =
            rt.block_on(gate.admit(&r1, &subject, "com.atproto.moderation.defs#reasonSpam"));
        assert!(matches!(limited, Err(ModError::RateLimited(_))));
        assert_eq!(checker.calls.load(Ordering::SeqCst), 2);
        assert_eq!(hydrator.calls.load(Ordering::SeqCst), 2);

        // Distinct reporter is isolated.
        assert!(rt
            .block_on(gate.admit(&r2, &subject, "com.atproto.moderation.defs#reasonSpam"))
            .is_ok());
        // Adding a 3rd reporter respects max_tracked_reporters = 2.
        clock.advance(chrono::Duration::seconds(1));
        assert!(rt
            .block_on(gate.admit(&r3, &subject, "com.atproto.moderation.defs#reasonSpam"))
            .is_ok());
        assert_eq!(gate.report_windows.lock().expect("lock").len(), 2);

        // Advancing past window restores r1.
        clock.advance(chrono::Duration::seconds(60));
        assert!(rt
            .block_on(gate.admit(&r1, &subject, "com.atproto.moderation.defs#reasonSpam"))
            .is_ok());
        Ok(())
    }

    #[test]
    fn remote_adapter_always_enforces_raw_cid_integrity_and_subject_uri_defaults_none(
    ) -> Result<(), ModError> {
        struct ProxyClaimingClient;

        #[async_trait]
        impl LabelerXrpcClient for ProxyClaimingClient {
            async fn get_delegation_token(
                &self,
                _: &Did,
                _: &SpaceRef,
            ) -> Result<String, LabelerCallError> {
                Ok(String::new())
            }
            async fn get_client_attestation(
                &self,
                _: &str,
            ) -> Result<ClientAttestation, LabelerCallError> {
                Ok(ClientAttestation {
                    assertion: String::new(),
                    client_id: String::new(),
                })
            }
            async fn space_create_record(
                &self,
                _: &Did,
                _: SpaceCreateRecord,
            ) -> Result<CreateRecordOutput, LabelerCallError> {
                Err(LabelerCallError::NotFound)
            }
            async fn space_put_record(
                &self,
                _: &Did,
                _: SpacePutRecord,
            ) -> Result<CreateRecordOutput, LabelerCallError> {
                Err(LabelerCallError::NotFound)
            }
            async fn space_delete_record(
                &self,
                _: &Did,
                _: SpaceDeleteRecord,
            ) -> Result<(), LabelerCallError> {
                Err(LabelerCallError::NotFound)
            }
            async fn space_get_record(
                &self,
                _: &Did,
                _: SpaceGetRecord,
            ) -> Result<Option<Value>, LabelerCallError> {
                Ok(None)
            }
            async fn space_get_blob(
                &self,
                _: &Did,
                _: SpaceGetBlob,
            ) -> Result<Option<SpaceBlob>, LabelerCallError> {
                Ok(Some(SpaceBlob::trusted_proxy_transformed(
                    b"bytes".to_vec(),
                    "image/jpeg".to_owned(),
                )))
            }
            async fn space_get_video(
                &self,
                _: &Did,
                req: SpaceGetVideo,
            ) -> Result<Option<SpaceVideo>, LabelerCallError> {
                Ok(Some(SpaceVideo {
                    playlist: format!("https://video.example.test/{}/playlist.m3u8", req.cid),
                    thumbnail: format!("https://video.example.test/{}/thumbnail.jpg", req.cid),
                }))
            }
        }

        let parsed: SpaceGetBlob = serde_json::from_value(serde_json::json!({
            "space": "at:space/did:plc:space0000000000000000001/app.example.space/s1",
            "repo": "did:plc:author000000000000000001",
            "cid": "bafkreitest",
        }))
        .expect("serde");
        assert_eq!(parsed.subject_uri, None);
        assert_eq!(parsed.max_bytes, 0);

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let labeler_did = Did::parse("did:plc:labelerblob000000000001")?;
        let adapter = RemoteAtprotoSpaceAdapter::new(
            Arc::new(ProxyClaimingClient),
            labeler_did.clone(),
            Arc::new(crate::clock::SystemClock),
        );
        let blob = rt
            .block_on(adapter.space_get_blob(&labeler_did, parsed))
            .expect("blob ok")
            .expect("some blob");
        assert_eq!(blob.integrity, BlobIntegrity::RawCid);

        let video_req = || {
            SpaceGetVideo {
            space: "at:space/did:plc:space0000000000000000001/app.example.space/s1".to_owned(),
            repo: "did:plc:author000000000000000001".to_owned(),
            cid: "bafkreivideo".to_owned(),
            subject_uri: "at:space/did:plc:space0000000000000000001/app.example.space/s1/did:plc:author000000000000000001/app.example.post/1".to_owned(),
        }
        };
        let video = rt
            .block_on(adapter.space_get_video(&labeler_did, video_req()))
            .expect("video ok");
        assert_eq!(
            video,
            Some(SpaceVideo {
                playlist: "https://video.example.test/bafkreivideo/playlist.m3u8".to_owned(),
                thumbnail: "https://video.example.test/bafkreivideo/thumbnail.jpg".to_owned(),
            })
        );

        let without_streaming = FailingHydrator("unused".to_owned());
        let absent = rt
            .block_on(without_streaming.space_get_video(&labeler_did, video_req()))
            .expect("default ok");
        assert_eq!(absent, None);
        Ok(())
    }
}
