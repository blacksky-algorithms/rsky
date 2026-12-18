use crate::space_remote::{
    ClientAttestation, CreateRecordOutput, LabelerCallError, LabelerXrpcClient, SpaceCreateRecord,
    SpaceDeleteRecord,
};
use async_trait::async_trait;
use rsky_moderation_core::{Did, SpaceRef};
use std::fmt;

#[derive(Clone)]
pub struct BffLabelerClient {
    pub bff_base_url: String,
    pub managed_api_token: String,
}

impl fmt::Debug for BffLabelerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BffLabelerClient")
            .field("bff_base_url", &self.bff_base_url)
            .field("managed_api_token", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
impl LabelerXrpcClient for BffLabelerClient {
    async fn get_delegation_token(
        &self,
        _labeler_did: &Did,
        _space: &SpaceRef,
    ) -> Result<String, LabelerCallError> {
        Err(LabelerCallError::Permanent(
            "BffLabelerClient::get_delegation_token not implemented".to_owned(),
        ))
    }

    async fn get_client_attestation(
        &self,
        _aud: &str,
    ) -> Result<ClientAttestation, LabelerCallError> {
        Err(LabelerCallError::Permanent(
            "BffLabelerClient::get_client_attestation not implemented".to_owned(),
        ))
    }

    async fn space_create_record(
        &self,
        _labeler_did: &Did,
        _req: SpaceCreateRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        Err(LabelerCallError::Permanent(
            "BffLabelerClient::space_create_record not implemented".to_owned(),
        ))
    }

    async fn space_delete_record(
        &self,
        _labeler_did: &Did,
        _req: SpaceDeleteRecord,
    ) -> Result<(), LabelerCallError> {
        Err(LabelerCallError::Permanent(
            "BffLabelerClient::space_delete_record not implemented".to_owned(),
        ))
    }
}
