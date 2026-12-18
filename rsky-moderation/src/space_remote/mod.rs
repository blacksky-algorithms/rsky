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

#[async_trait]
pub trait SpaceRecordHydrator: Send + Sync {
    async fn fetch_record(&self, subject: &ModSubject) -> Result<Option<Value>, ModError>;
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
}

#[async_trait]
impl SpaceRecordHydrator for RemoteAtprotoSpaceAdapter {
    async fn fetch_record(&self, subject: &ModSubject) -> Result<Option<Value>, ModError> {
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
        match self.inner.space_get_record(&self.labeler_did, req).await {
            Ok(v) => Ok(v),
            Err(LabelerCallError::NotFound | LabelerCallError::SpaceForbidden) => Ok(None),
            Err(_) => Err(ModError::Unavailable(
                "space record hydration unavailable".to_owned(),
            )),
        }
    }
}

const NO_SPACE_ACCESS: &str = "caller does not have access to this space";

/// Reporter-standing gate for space reports. Standing is decided before any
/// hydration so an unauthorized reporter can never trigger a fetch, and the
/// refusal is identical whether or not the subject exists.
pub struct SpaceReportGate {
    checker: Arc<dyn ReporterAccessChecker>,
    hydrator: Option<Arc<dyn SpaceRecordHydrator>>,
}

impl SpaceReportGate {
    pub fn new(
        checker: Arc<dyn ReporterAccessChecker>,
        hydrator: Option<Arc<dyn SpaceRecordHydrator>>,
    ) -> Self {
        Self { checker, hydrator }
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
        let Some(hydrator) = &self.hydrator else {
            return Ok(None);
        };
        Ok(hydrator.fetch_record(subject).await.ok().flatten())
    }
}

#[cfg(feature = "postgres")]
pub use pg_entry::*;

#[cfg(feature = "postgres")]
mod pg_entry {
    use super::SpaceReportGate;
    use crate::authz::ReadScope;
    use crate::host::space_handlers;
    use crate::host::OzoneHost;
    use crate::store::space_pg::{
        SpaceEventQuery, SpaceEventRow, SpaceStatusQuery, SpaceStatusRow,
    };
    use rsky_moderation_core::command::{CreateReportCmd, CreateReportOutput};
    use rsky_moderation_core::{ModCommand, ModError, VerifiedCaller};

    /// Space `createReport` with reporter standing + snapshot capture. Authorization
    /// runs first, then the gate, then the write.
    pub async fn create_gated_space_report<'a>(
        host: &'a OzoneHost,
        caller: &VerifiedCaller,
        cmd: CreateReportCmd,
        gate: &'a SpaceReportGate,
    ) -> Result<CreateReportOutput, ModError> {
        if !cmd.touches_spaces() {
            return Err(ModError::InvalidRequest(
                "gated space report requires a space subject".to_owned(),
            ));
        }
        host.execute(caller, cmd, move |h, authorized| async move {
            space_handlers::do_space_create_report_gated(h, authorized, Some(gate)).await
        })
        .await
    }

    pub async fn space_query_statuses(
        host: &OzoneHost,
        scope: &ReadScope,
        filter: &SpaceStatusQuery,
    ) -> Result<Vec<SpaceStatusRow>, ModError> {
        space_handlers::do_space_query_statuses(host, scope, filter).await
    }

    pub async fn space_query_events(
        host: &OzoneHost,
        scope: &ReadScope,
        filter: &SpaceEventQuery,
    ) -> Result<Vec<SpaceEventRow>, ModError> {
        space_handlers::do_space_query_events(host, scope, filter).await
    }

    pub async fn space_get_event(
        host: &OzoneHost,
        scope: &ReadScope,
        id: i64,
    ) -> Result<Option<SpaceEventRow>, ModError> {
        space_handlers::do_space_get_event(host, scope, id).await
    }
}
