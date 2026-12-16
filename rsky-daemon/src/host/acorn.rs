//! The services that say which spaces to sync and delegate access to them.

use crate::auth::{NoopAuthProvider, SyncAssertions, SyncAuthProvider};
use crate::error::DaemonError;
use crate::host::bff::{non_empty_secret, BffClient, BffDelegated};
use crate::host::Host;
use crate::types::SecretString;
use async_trait::async_trait;
use rsky_space::SpaceId;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Notify;

/// A space as the service listing it knows it. Its generation is higher each
/// time the space is bound to a feed anew.
#[derive(Debug, Clone)]
pub struct Binding {
    pub space: SpaceId,
    pub generation: i64,
    pub state: String,
}

/// The space is registered, and waits for a syncer to hold its records.
pub const REGISTERED: &str = "host_registered";
pub const ACTIVE: &str = "active";
/// The space waits for its syncers to have deleted their copies.
pub const DELETING: &str = "deleting";

pub const ACK_OBSERVED: &str = "community.blacksky.space.ackSyncersObserved";
pub const ACK_DELETED: &str = "community.blacksky.space.ackDeleted";

fn failed(error: reqwest::Error) -> DaemonError {
    DaemonError::UpstreamHttp {
        status: error.status().map_or(0, |status| status.as_u16()),
        error: "RequestFailed".into(),
        message: error.without_url().to_string(),
    }
}

async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response, DaemonError> {
    let response = request.send().await.map_err(failed)?;
    response.error_for_status().map_err(failed)
}

pub(crate) async fn json_of<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
) -> Result<T, DaemonError> {
    send(request).await?.json().await.map_err(failed)
}

impl Host {
    /// Every space listed, or `None` when no service lists them.
    pub(crate) async fn list_spaces(&self) -> Result<Option<Vec<Binding>>, DaemonError> {
        #[derive(Deserialize)]
        struct Entry {
            space: String,
            generation: i64,
            state: String,
        }
        #[derive(Deserialize)]
        struct Listing {
            spaces: Vec<Entry>,
        }
        let Some(url) = &self.config.spaces_url else {
            return Ok(None);
        };
        let listing: Listing = json_of(
            self.http
                .get(format!("{}/admin/sync-spaces", url.trim_end_matches('/')))
                .query(
                    &self
                        .config
                        .authority
                        .as_ref()
                        .map(|did| [("authority", did)]),
                )
                .header("X-RSKY-KEY", &self.config.spaces_key),
        )
        .await?;
        let mut spaces = Vec::with_capacity(listing.spaces.len());
        for entry in listing.spaces {
            let Ok(space) = SpaceId::parse(&entry.space) else {
                tracing::error!(space = entry.space, "a listed space has no valid URI");
                continue;
            };
            let wanted = space.space_type == self.config.space_type
                && self
                    .config
                    .authority
                    .as_ref()
                    .is_none_or(|authority| *authority == space.authority);
            if wanted {
                spaces.push(Binding {
                    space,
                    generation: entry.generation,
                    state: entry.state,
                });
            }
        }
        Ok(Some(spaces))
    }

    /// Tell the service listing the spaces how far this syncer is with one.
    pub(crate) async fn acknowledge(
        &self,
        method: &str,
        space: &SpaceId,
        generation: i64,
    ) -> Result<(), DaemonError> {
        let Some(url) = &self.config.feeds_url else {
            return Ok(());
        };
        let token = self
            .identity
            .mint(&self.config.feeds_did, method, self.now());
        send(
            self.http
                .post(format!("{}/xrpc/{method}", url.trim_end_matches('/')))
                .bearer_auth(token)
                .json(&json!({ "space": space.space_ref(), "generation": generation })),
        )
        .await?;
        Ok(())
    }

    /// What authorizes this syncer for the space bound at `generation`.
    pub(crate) fn auth_provider(&self, generation: i64) -> Arc<dyn SyncAuthProvider> {
        let bff = self.config.bff_url.as_deref().map(|url| {
            BffClient::new(
                self.http.clone(),
                url,
                &self.config.bff_token,
                self.config.bff_profile.clone(),
            )
        });
        match (&self.config.auth_url, bff) {
            (Some(url), bff) if generation > 0 => Arc::new(Delegated {
                http: self.http.clone(),
                url: url.trim_end_matches('/').to_string(),
                key: SecretString::new(&self.config.auth_key),
                generation,
                rediscover: self.rediscover.clone(),
                bff,
            }),
            (_, Some(bff)) => Arc::new(BffDelegated {
                bff,
                subject_did: (generation == 0)
                    .then(|| self.config.bff_subject_did.clone())
                    .flatten(),
            }),
            _ => Arc::new(NoopAuthProvider),
        }
    }
}

/// Asks for the authority's own delegation, which its account holds.
struct Delegated {
    http: reqwest::Client,
    url: String,
    key: SecretString,
    generation: i64,
    rediscover: Arc<Notify>,
    bff: Option<BffClient>,
}

#[async_trait]
impl SyncAuthProvider for Delegated {
    async fn auth_assertions(
        &self,
        space: &SpaceId,
        authority_aud: &str,
    ) -> Result<SyncAssertions, DaemonError> {
        const CONFLICT: u16 = 409;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Delegation {
            delegation_token: String,
            #[serde(default)]
            client_attestation: Option<String>,
        }
        let url = format!(
            "{}/internal/native-spaces/{}/delegation",
            self.url, space.authority
        );
        let answer = json_of::<Delegation>(
            self.http
                .post(url)
                .header("X-Acorn-Auth-Key", self.key.as_str())
                .json(&json!({ "spaceUri": space.space_ref(), "generation": self.generation })),
        )
        .await;
        if matches!(answer, Err(DaemonError::UpstreamHttp { status, .. }) if status == CONFLICT) {
            self.rediscover.notify_one();
        }
        let delegation = answer.map_err(|error| DaemonError::AuthProvider(error.to_string()))?;
        let delegation_token = non_empty_secret(delegation.delegation_token, "delegation token")?;
        let client_attestation = match delegation
            .client_attestation
            .filter(|value| !value.trim().is_empty())
        {
            Some(attestation) => Some(SecretString::new(attestation)),
            None => match &self.bff {
                Some(bff) => Some(bff.client_attestation(authority_aud).await?),
                None => None,
            },
        };
        Ok(SyncAssertions {
            delegation_token: Some(delegation_token),
            client_attestation,
        })
    }
}
