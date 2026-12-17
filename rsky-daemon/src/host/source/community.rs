//! Community spaces, each bound to a feed. One service lists them, and another
//! holds the accounts that delegate access.

use super::{base, json_of, send, Binding, SpaceSource, Stage, Tools};
use crate::auth::{NoopAuthProvider, SyncAssertions, SyncAuthProvider};
use crate::error::DaemonError;
use crate::host::config::HostConfig;
use crate::types::SecretString;
use async_trait::async_trait;
use rsky_space::SpaceId;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Notify;

pub const ACK_OBSERVED: &str = "community.blacksky.space.ackSyncersObserved";
pub const ACK_DELETED: &str = "community.blacksky.space.ackDeleted";

struct Service {
    url: String,
    key: SecretString,
}

pub(super) struct Community {
    tools: Tools,
    authority: Option<String>,
    space_type: String,
    spaces: Option<Service>,
    auth: Option<Service>,
    feeds: Option<(String, String)>,
}

impl Community {
    pub(super) fn new(config: &HostConfig, tools: Tools) -> Self {
        let service = |url: &Option<String>, key: &str| {
            url.as_deref().map(|url| Service {
                url: base(url),
                key: SecretString::new(key),
            })
        };
        let feeds = config.feeds_url.as_deref();
        Self {
            tools,
            authority: config.authority.clone(),
            space_type: config.space_type.clone(),
            spaces: service(&config.spaces_url, &config.spaces_key),
            auth: service(&config.auth_url, &config.auth_key),
            feeds: feeds.map(|url| (base(url), config.feeds_did.clone())),
        }
    }
}

#[async_trait]
impl SpaceSource for Community {
    async fn list(&self) -> Result<Option<Vec<Binding>>, DaemonError> {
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
        let Some(service) = &self.spaces else {
            return Ok(None);
        };
        let listing: Listing = json_of(
            self.tools
                .http
                .get(format!("{}/admin/sync-spaces", service.url))
                .query(&self.authority.as_ref().map(|did| [("authority", did)]))
                .header("X-RSKY-KEY", service.key.as_str()),
        )
        .await?;
        let mut spaces = Vec::with_capacity(listing.spaces.len());
        for entry in listing.spaces {
            let Ok(space) = SpaceId::parse(&entry.space) else {
                tracing::error!(space = entry.space, "a listed space has no valid URI");
                continue;
            };
            let wanted = space.space_type == self.space_type
                && self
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

    async fn acknowledge(
        &self,
        stage: Stage,
        space: &SpaceId,
        generation: i64,
    ) -> Result<(), DaemonError> {
        let Some((url, did)) = &self.feeds else {
            return Ok(());
        };
        let method = match stage {
            Stage::Observed => ACK_OBSERVED,
            Stage::Deleted => ACK_DELETED,
        };
        send(
            self.tools
                .http
                .post(format!("{url}/xrpc/{method}"))
                .bearer_auth(self.tools.mint(did, method))
                .json(&json!({ "space": space.uri(), "generation": generation })),
        )
        .await?;
        Ok(())
    }

    fn auth_provider(&self, generation: i64) -> Arc<dyn SyncAuthProvider> {
        match &self.auth {
            Some(service) if generation > 0 => Arc::new(Delegated {
                http: self.tools.http.clone(),
                url: service.url.clone(),
                key: service.key.clone(),
                generation,
                rediscover: self.tools.rediscover.clone(),
            }),
            _ => Arc::new(NoopAuthProvider),
        }
    }

    fn ends_spaces(&self) -> bool {
        true
    }
}

/// Asks for the authority's own delegation, which its account holds.
struct Delegated {
    http: reqwest::Client,
    url: String,
    key: SecretString,
    generation: i64,
    rediscover: Arc<Notify>,
}

#[async_trait]
impl SyncAuthProvider for Delegated {
    async fn auth_assertions(
        &self,
        space: &SpaceId,
        _authority_aud: &str,
    ) -> Result<SyncAssertions, DaemonError> {
        const CONFLICT: u16 = 409;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Delegation {
            delegation_token: String,
        }
        let url = format!(
            "{}/internal/native-spaces/{}/delegation",
            self.url, space.authority
        );
        let answer = json_of::<Delegation>(
            self.http
                .post(url)
                .header("X-Acorn-Auth-Key", self.key.as_str())
                .json(&json!({ "spaceUri": space.uri(), "generation": self.generation })),
        )
        .await;
        if matches!(answer, Err(DaemonError::UpstreamHttp { status, .. }) if status == CONFLICT) {
            self.rediscover.notify_one();
        }
        let delegation = answer.map_err(|error| DaemonError::AuthProvider(error.to_string()))?;
        Ok(SyncAssertions {
            delegation_token: Some(SecretString::new(delegation.delegation_token)),
            client_attestation: None,
        })
    }
}
