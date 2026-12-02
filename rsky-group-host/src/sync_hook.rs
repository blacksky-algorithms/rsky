//! In-process notification of control-plane space commits, for embeddings
//! that keep a co-located syncer current without waiting on the network.

use crate::error::Result;
use async_trait::async_trait;

#[async_trait]
pub trait LocalSyncHook: Send + Sync {
    async fn on_space_commit(&self, group_did: &str, space_id: &str, rev: &str) -> Result<()>;

    async fn on_credentials_revoked(
        &self,
        group_did: &str,
        space_id: &str,
        revoked_dids: &[String],
    ) -> Result<()>;
}

pub struct NoopSyncHook;

#[async_trait]
impl LocalSyncHook for NoopSyncHook {
    async fn on_space_commit(&self, _group_did: &str, _space_id: &str, _rev: &str) -> Result<()> {
        Ok(())
    }

    async fn on_credentials_revoked(
        &self,
        _group_did: &str,
        _space_id: &str,
        _revoked_dids: &[String],
    ) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn noop_accepts_everything() {
        NoopSyncHook.on_space_commit("g", "s", "r").await.unwrap();
        NoopSyncHook
            .on_credentials_revoked("g", "s", &["did:plc:a".into()])
            .await
            .unwrap();
    }
}
