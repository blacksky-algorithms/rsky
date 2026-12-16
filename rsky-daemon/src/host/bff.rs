//! Internal BFF client for space client attestations and delegation tokens.

use crate::auth::{SyncAssertions, SyncAuthProvider};
use crate::error::DaemonError;
use crate::host::acorn::json_of;
use crate::types::SecretString;
use async_trait::async_trait;
use rsky_space::SpaceId;
use serde::Deserialize;
use serde_json::json;

/// Calls a BFF's internal attestation and delegation endpoints.
pub(crate) struct BffClient {
    http: reqwest::Client,
    url: String,
    token: SecretString,
    profile: Option<String>,
}

impl BffClient {
    pub(crate) fn new(
        http: reqwest::Client,
        url: &str,
        token: &str,
        profile: Option<String>,
    ) -> Self {
        Self {
            http,
            url: url.trim_end_matches('/').to_string(),
            token: SecretString::new(token),
            profile,
        }
    }

    pub(crate) async fn client_attestation(
        &self,
        authority_aud: &str,
    ) -> Result<SecretString, DaemonError> {
        #[derive(Deserialize)]
        struct Response {
            attestation: String,
        }
        let mut body = json!({ "aud": authority_aud });
        if let Some(profile) = &self.profile {
            body["profile"] = json!(profile);
        }
        let response: Response = json_of(
            self.http
                .post(format!("{}/internal/client-attestation", self.url))
                .bearer_auth(self.token.as_str())
                .json(&body),
        )
        .await
        .map_err(|error| DaemonError::AuthProvider(error.to_string()))?;
        non_empty_secret(response.attestation, "client attestation")
    }

    async fn delegation_token(
        &self,
        subject_did: &str,
        space_ref: &str,
    ) -> Result<SecretString, DaemonError> {
        #[derive(Deserialize)]
        struct Response {
            token: String,
        }
        let managed = json_of::<Response>(
            self.http
                .get(format!(
                    "{}/internal/xrpc/com.atproto.space.getDelegationToken",
                    self.url
                ))
                .query(&[("space", space_ref)])
                .bearer_auth(self.token.as_str())
                .header("X-BFF-DID", subject_did),
        )
        .await;
        let response = match managed {
            Ok(response) => response,
            Err(DaemonError::UpstreamHttp { status: 404, .. }) => json_of::<Response>(
                self.http
                    .post(format!("{}/internal/space/delegation-token", self.url))
                    .bearer_auth(self.token.as_str())
                    .json(&json!({ "did": subject_did, "space": space_ref })),
            )
            .await
            .map_err(|error| DaemonError::AuthProvider(error.to_string()))?,
            Err(error) => return Err(DaemonError::AuthProvider(error.to_string())),
        };
        non_empty_secret(response.token, "delegation token")
    }
}

pub(crate) fn non_empty_secret(value: String, label: &str) -> Result<SecretString, DaemonError> {
    if value.trim().is_empty() {
        return Err(DaemonError::AuthProvider(format!("empty {label}")));
    }
    Ok(SecretString::new(value))
}

/// Asks a BFF for both a client attestation and a space delegation token.
pub(crate) struct BffDelegated {
    pub(crate) bff: BffClient,
    pub(crate) subject_did: Option<String>,
}

#[async_trait]
impl SyncAuthProvider for BffDelegated {
    async fn auth_assertions(
        &self,
        space: &SpaceId,
        authority_aud: &str,
    ) -> Result<SyncAssertions, DaemonError> {
        let subject_did = self.subject_did.as_deref().unwrap_or(&space.authority);
        let delegation_token = self
            .bff
            .delegation_token(subject_did, &space.space_ref())
            .await?;
        let client_attestation = self.bff.client_attestation(authority_aud).await?;
        Ok(SyncAssertions {
            delegation_token: Some(delegation_token),
            client_attestation: Some(client_attestation),
        })
    }
}
