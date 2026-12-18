pub mod bff_client;
pub mod outbox_worker;

use async_trait::async_trait;
use rsky_moderation_core::{Did, SpaceRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
}
