#[cfg(feature = "postgres")]
pub mod outbox_worker;

use crate::clock::Clock;
use async_trait::async_trait;
use rsky_moderation_core::{Did, ModError, ModSubject, SpaceRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceBlob {
    pub bytes: Vec<u8>,
    pub content_type: String,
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
    ) -> Result<bool, ModError>;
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
        self.inner.space_get_blob(labeler_did, req).await
    }
}

const NO_SPACE_ACCESS: &str = "caller does not have access to this space";

/// Reporter-standing gate for space reports. Standing is decided before any
/// hydration so an unauthorized reporter can never trigger a fetch, and the
/// refusal is identical whether or not the subject exists.
pub struct SpaceReportGate {
    checker: Arc<dyn ReporterAccessChecker>,
    hydrator: Option<(Arc<dyn LabelerXrpcClient>, Did)>,
}

impl SpaceReportGate {
    pub fn new(
        checker: Arc<dyn ReporterAccessChecker>,
        hydrator: Option<(Arc<dyn LabelerXrpcClient>, Did)>,
    ) -> Self {
        Self { checker, hydrator }
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn hydrator(&self) -> Option<(&Arc<dyn LabelerXrpcClient>, &Did)> {
        self.hydrator.as_ref().map(|(c, d)| (c, d))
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
        let is_appeal = reason_type.ends_with("#reasonAppeal");
        let allowed = self
            .checker
            .can_report(reporter, subject, is_appeal)
            .await
            .map_err(|e| match e {
                ModError::Unavailable(_) | ModError::Internal(_) => {
                    ModError::Unavailable("reporter access check unavailable".to_owned())
                }
                _ => ModError::Forbidden(NO_SPACE_ACCESS.to_owned()),
            })?;
        if !allowed {
            return Err(ModError::Forbidden(NO_SPACE_ACCESS.to_owned()));
        }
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
    pub fn build(cfg: SpacesRuntimeConfig) -> Self {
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
        let report_gate = Arc::new(SpaceReportGate::new(
            cfg.reporter_checker,
            Some((cfg.labeler_client, cfg.labeler_did)),
        ));
        let outbox_wakeup = Arc::new(tokio::sync::Notify::new());
        let outbox_worker = Arc::new(outbox_worker::SpaceLabelOutboxWorker::new(
            cfg.pool,
            adapter,
            cfg.clock,
            outbox_wakeup,
            cfg.outbox_config,
        ));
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

    struct AlwaysAllowChecker;

    #[async_trait]
    impl ReporterAccessChecker for AlwaysAllowChecker {
        async fn can_report(
            &self,
            _reporter: &Did,
            _subject: &ModSubject,
            _is_appeal: bool,
        ) -> Result<bool, ModError> {
            Ok(true)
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
}
