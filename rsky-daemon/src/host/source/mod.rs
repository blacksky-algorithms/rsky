//! A space source lists the spaces to sync and gets permission to read them.
//! The protocol leaves both to the application a syncer belongs to.

mod appview;
mod community;

pub use appview::LIST_SPACES;
pub use community::{ACK_DELETED, ACK_OBSERVED};

use crate::auth::SyncAuthProvider;
use crate::error::DaemonError;
use crate::host::config::{HostConfig, SourceKind};
use crate::host::identity::ServiceIdentity;
use crate::types::Clock;
use async_trait::async_trait;
use rsky_space::SpaceId;
use serde::de::DeserializeOwned;
use std::sync::Arc;
use tokio::sync::Notify;

/// The space is registered, and waits for a syncer to hold its records.
pub const REGISTERED: &str = "host_registered";
pub const ACTIVE: &str = "active";
/// The space waits for its syncers to delete their copies.
pub const DELETING: &str = "deleting";

/// A space as its source lists it. The generation increases each time the
/// source binds the space again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub space: SpaceId,
    pub generation: i64,
    pub state: String,
}

/// The stage this syncer has reached with a space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Observed,
    Deleted,
}

#[async_trait]
pub trait SpaceSource: Send + Sync {
    /// Every space to sync, or `None` when the source has no list.
    async fn list(&self) -> Result<Option<Vec<Binding>>, DaemonError>;

    /// Tell the source which stage this syncer has reached with a space.
    async fn acknowledge(
        &self,
        stage: Stage,
        space: &SpaceId,
        generation: i64,
    ) -> Result<(), DaemonError>;

    /// The auth provider for this syncer in a space bound at `generation`.
    fn auth_provider(&self, generation: i64) -> Arc<dyn SyncAuthProvider>;

    /// Whether a space that drops off the list has ended. If not, the list
    /// only adds spaces: one is synced until its authority says it is deleted.
    fn ends_spaces(&self) -> bool;
}

/// The dependencies every source shares.
pub struct Tools {
    pub http: reqwest::Client,
    pub identity: Arc<ServiceIdentity>,
    pub clock: Arc<dyn Clock>,
    /// Notified to list the spaces again.
    pub rediscover: Arc<Notify>,
}

pub fn open(config: &HostConfig, tools: Tools) -> Result<Arc<dyn SpaceSource>, DaemonError> {
    Ok(match config.space_source {
        SourceKind::Community => Arc::new(community::Community::new(config, tools)),
        SourceKind::Appview => Arc::new(appview::Appview::new(config, tools)?),
    })
}

impl Tools {
    fn mint(&self, audience: &str, method: &str) -> String {
        self.identity
            .mint(audience, method, self.clock.now().timestamp())
    }
}

fn base(url: &str) -> String {
    url.trim_end_matches('/').to_string()
}

pub(crate) fn failed(error: reqwest::Error) -> DaemonError {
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

async fn json_of<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T, DaemonError> {
    send(request).await?.json().await.map_err(failed)
}
