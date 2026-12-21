//! The spaces of an appview's users. The appview lists them in pages, and
//! another service proves which application this syncer belongs to.

use super::{base, json_of, Binding, SpaceSource, Stage, Tools, ACTIVE};
use crate::auth::{SyncAssertions, SyncAuthProvider};
use crate::error::DaemonError;
use crate::host::config::HostConfig;
use crate::types::SecretString;
use async_trait::async_trait;
use rsky_lexicon::com::atproto::space::ListSpacesOutput;
use rsky_space::SpaceId;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::sync::Arc;

pub const LIST_SPACES: &str = "community.blacksky.audience.listSpaces";
const PAGE_LIMIT: &str = "1000";

/// A service's base URL and the value configured with it. Both must be set.
fn service(needed: &str, url: Option<&str>, with: &str) -> Result<(String, String), DaemonError> {
    match url {
        Some(url) if !with.is_empty() => Ok((base(url), with.to_string())),
        _ => Err(DaemonError::Identity(format!(
            "the appview source needs {needed}"
        ))),
    }
}

pub(super) struct Appview {
    tools: Arc<Tools>,
    authority: Option<String>,
    space_type: String,
    spaces_url: String,
    spaces_did: String,
    auth_url: String,
    auth_key: SecretString,
    auth_profile: Option<String>,
}

impl Appview {
    pub(super) fn new(config: &HostConfig, tools: Tools) -> Result<Self, DaemonError> {
        let (spaces_url, spaces_did) = service(
            "the URL and DID of the service that lists spaces",
            config.spaces_url.as_deref(),
            &config.spaces_did,
        )?;
        let (auth_url, auth_key) = service(
            "the URL and key of the service that proves which application this is",
            config.auth_url.as_deref(),
            &config.auth_key,
        )?;
        Ok(Self {
            tools: Arc::new(tools),
            authority: config.authority.clone(),
            space_type: config.space_type.clone(),
            spaces_url,
            spaces_did,
            auth_url,
            auth_key: SecretString::new(auth_key),
            auth_profile: config.auth_profile.clone(),
        })
    }

    async fn page(&self, cursor: Option<&str>) -> Result<ListSpacesOutput, DaemonError> {
        let mut query = vec![("limit", PAGE_LIMIT), ("spaceType", &self.space_type)];
        query.extend(self.authority.as_deref().map(|did| ("spaceDid", did)));
        query.extend(cursor.map(|cursor| ("cursor", cursor)));
        json_of(
            self.tools
                .http
                .get(format!("{}/xrpc/{LIST_SPACES}", self.spaces_url))
                .query(&query)
                .bearer_auth(self.tools.mint(&self.spaces_did, LIST_SPACES)),
        )
        .await
    }

    fn is_wanted(&self, space: &SpaceId) -> bool {
        space.space_type == self.space_type
            && self
                .authority
                .as_ref()
                .is_none_or(|authority| *authority == space.authority)
    }
}

#[async_trait]
impl SpaceSource for Appview {
    async fn list(&self) -> Result<Option<Vec<Binding>>, DaemonError> {
        let mut spaces = Vec::new();
        let mut cursors = HashSet::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self.page(cursor.as_deref()).await?;
            for entry in page.spaces {
                match SpaceId::parse(&entry.space) {
                    Ok(space) if self.is_wanted(&space) => spaces.push(Binding {
                        space,
                        generation: 0,
                        state: ACTIVE.to_string(),
                    }),
                    _ => tracing::error!(space = entry.space, "a listed space is not of our kind"),
                }
            }
            match page.cursor.filter(|next| !next.is_empty()) {
                Some(next) if !cursors.insert(next.clone()) => {
                    return Err(DaemonError::PaginationLimit(
                        "the list of spaces goes round in a circle".into(),
                    ));
                }
                Some(next) => cursor = Some(next),
                None => return Ok(Some(spaces)),
            }
        }
    }

    async fn acknowledge(&self, _: Stage, _: &SpaceId, _: i64) -> Result<(), DaemonError> {
        Ok(())
    }

    fn auth_provider(&self, _generation: i64) -> Arc<dyn SyncAuthProvider> {
        Arc::new(Vouched {
            tools: self.tools.clone(),
            url: self.auth_url.clone(),
            key: self.auth_key.clone(),
            profile: self.auth_profile.clone(),
        })
    }

    fn ends_spaces(&self) -> bool {
        false
    }
}

/// Asks a service for proof of which application this syncer belongs to.
struct Vouched {
    tools: Arc<Tools>,
    url: String,
    key: SecretString,
    profile: Option<String>,
}

#[async_trait]
impl SyncAuthProvider for Vouched {
    async fn auth_assertions(
        &self,
        _: &SpaceId,
        authority_aud: &str,
    ) -> Result<SyncAssertions, DaemonError> {
        #[derive(Deserialize)]
        struct Proof {
            attestation: String,
        }
        let mut asked = json!({ "aud": authority_aud });
        if let Some(profile) = &self.profile {
            asked["profile"] = json!(profile);
        }
        let proof: Proof = json_of(
            self.tools
                .http
                .post(format!("{}/internal/client-attestation", self.url))
                .bearer_auth(self.key.as_str())
                .json(&asked),
        )
        .await
        .map_err(|error| DaemonError::AuthProvider(error.to_string()))?;
        if proof.attestation.trim().is_empty() {
            return Err(DaemonError::AuthProvider("an empty proof".into()));
        }
        Ok(SyncAssertions {
            client_attestation: Some(SecretString::new(proof.attestation)),
            delegation_token: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::identity::ServiceIdentity;
    use crate::SystemClock;
    use clap::Parser;

    #[tokio::test]
    async fn an_appview_is_told_of_no_stage() {
        let key = hex::encode([7u8; 32]);
        let mut arguments = vec!["rsky-daemon", "--service-did", "did:web:daemon.test"];
        arguments.extend(["--signing-key", &key, "--space-source", "appview"]);
        // Nothing listens at either address.
        arguments.extend([
            "--spaces-url",
            "http://127.0.0.1:1",
            "--spaces-did",
            "did:web:a",
        ]);
        arguments.extend(["--auth-url", "http://127.0.0.1:1", "--auth-key", "key"]);
        let tools = Tools {
            http: reqwest::Client::new(),
            identity: Arc::new(ServiceIdentity::new("did:web:daemon.test", &key).unwrap()),
            clock: Arc::new(SystemClock),
            rediscover: Arc::default(),
        };
        let source = Appview::new(&HostConfig::parse_from(arguments), tools).unwrap();
        let space = SpaceId::parse("at:space/did:plc:a/com.example.group/one").unwrap();
        for stage in [Stage::Observed, Stage::Deleted] {
            assert!(source.acknowledge(stage, &space, 0).await.is_ok());
        }
    }
}
