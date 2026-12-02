use crate::config::GroupHostConfig;
use crate::error::{GroupHostError, Result};
use crate::oauth::{IdentityResolver, NetworkIdentityResolver};
use crate::policy::{DefaultGroupPolicy, GroupPolicy};
use crate::store::{
    AuthStore, LifecycleStore, MembershipStore, ModerationStore, SqliteStores, Stores,
};
use crate::sync_hook::{LocalSyncHook, NoopSyncHook};
use std::path::Path;
use std::sync::Arc;

const IN_MEMORY: &str = ":memory:";

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<GroupHostConfig>,
    pub lifecycle_store: Arc<dyn LifecycleStore>,
    pub auth_store: Arc<dyn AuthStore>,
    pub membership_store: Arc<dyn MembershipStore>,
    pub moderation_store: Arc<dyn ModerationStore>,
    pub policy: Arc<dyn GroupPolicy>,
    pub sync_hook: Arc<dyn LocalSyncHook>,
    pub identity: Arc<dyn IdentityResolver>,
    /// When set, the space host's XRPC surface is served alongside the group host's.
    pub space_host_state: Option<rsky_space_host::http::AppState>,
    pub http_client: reqwest::Client,
}

impl AppState {
    /// SQLite stores at `config.sqlite_path` (`:memory:` for a transient
    /// database), the default policy, and no sync hook.
    pub fn new_sqlite(config: GroupHostConfig) -> Result<Self> {
        let stores = if config.sqlite_path == Path::new(IN_MEMORY) {
            SqliteStores::open_in_memory()?
        } else {
            if let Some(dir) = config.sqlite_path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| {
                    GroupHostError::Storage(format!("creating {}: {e}", dir.display()))
                })?;
            }
            SqliteStores::open_file(&config.sqlite_path)?
        };
        let stores: Stores = stores.into();
        let policy = Arc::new(DefaultGroupPolicy::new(
            stores.lifecycle.clone(),
            stores.membership.clone(),
            stores.moderation.clone(),
        ));
        Ok(Self::with_components(
            config,
            stores,
            policy,
            Arc::new(NoopSyncHook),
        ))
    }

    pub fn with_components(
        config: GroupHostConfig,
        stores: Stores,
        policy: Arc<dyn GroupPolicy>,
        sync_hook: Arc<dyn LocalSyncHook>,
    ) -> Self {
        let identity = Arc::new(NetworkIdentityResolver::new(&config.plc_url));
        Self {
            identity,
            config: Arc::new(config),
            lifecycle_store: stores.lifecycle,
            auth_store: stores.auth,
            membership_store: stores.membership,
            moderation_store: stores.moderation,
            policy,
            sync_hook,
            space_host_state: None,
            http_client: reqwest::Client::new(),
        }
    }

    pub fn with_space_host(mut self, space_host: rsky_space_host::http::AppState) -> Self {
        self.space_host_state = Some(space_host);
        self
    }

    pub fn with_identity(mut self, identity: Arc<dyn IdentityResolver>) -> Self {
        self.identity = identity;
        self
    }

    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = client;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{GroupAction, PolicyDecision};
    use async_trait::async_trait;
    use std::sync::Mutex;

    struct AllowAll;

    #[async_trait]
    impl GroupPolicy for AllowAll {
        async fn can_perform_action(
            &self,
            _group_did: &str,
            _actor_did: &str,
            _action: &GroupAction,
        ) -> Result<PolicyDecision> {
            Ok(PolicyDecision::Allow)
        }
        async fn is_banned(&self, _group_did: &str, actor_did: &str) -> Result<bool> {
            Ok(actor_did == "did:plc:banned")
        }
        async fn grantable_scopes(
            &self,
            _group_did: &str,
            _actor_did: &str,
            requested: &[String],
        ) -> Result<Vec<String>> {
            Ok(requested.to_vec())
        }
    }

    #[derive(Default)]
    struct Recording(Mutex<Vec<String>>);

    #[async_trait]
    impl LocalSyncHook for Recording {
        async fn on_space_commit(&self, group_did: &str, space_id: &str, rev: &str) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("commit {group_did} {space_id} {rev}"));
            Ok(())
        }
        async fn on_credentials_revoked(
            &self,
            group_did: &str,
            space_id: &str,
            revoked_dids: &[String],
        ) -> Result<()> {
            self.0.lock().unwrap().push(format!(
                "revoked {group_did} {space_id} {}",
                revoked_dids.join(",")
            ));
            Ok(())
        }
    }

    #[tokio::test]
    async fn with_components_uses_injected_policy_and_hook() {
        let hook = Arc::new(Recording::default());
        let state = AppState::with_components(
            GroupHostConfig::for_test("groups.test"),
            SqliteStores::open_in_memory().unwrap().into(),
            Arc::new(AllowAll),
            hook.clone(),
        )
        .with_http_client(reqwest::Client::new());
        let cloned = state.clone();

        assert!(cloned
            .policy
            .can_write_as_group("did:plc:g", "did:plc:a", "app.bsky.feed.post")
            .await
            .unwrap()
            .is_allowed());
        assert!(cloned
            .policy
            .is_banned("g", "did:plc:banned")
            .await
            .unwrap());
        cloned
            .sync_hook
            .on_space_commit("g", "s", "3k")
            .await
            .unwrap();
        cloned
            .sync_hook
            .on_credentials_revoked("g", "s", &["did:plc:a".into(), "did:plc:b".into()])
            .await
            .unwrap();
        assert_eq!(
            *hook.0.lock().unwrap(),
            vec!["commit g s 3k", "revoked g s did:plc:a,did:plc:b"]
        );
        assert!(cloned.space_host_state.is_none());
        assert_eq!(cloned.config.hostname, "groups.test");
    }

    #[tokio::test]
    async fn new_sqlite_in_memory_uses_default_policy() {
        let state = AppState::new_sqlite(GroupHostConfig::for_test("groups.test")).unwrap();
        assert!(matches!(
            state.policy.can_read_as_group("g", "a").await,
            Err(GroupHostError::GroupNotFound(_))
        ));
        state
            .sync_hook
            .on_space_commit("g", "s", "r")
            .await
            .unwrap();
    }

    #[test]
    fn new_sqlite_creates_the_database_directory() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = GroupHostConfig::for_test("groups.test");
        config.sqlite_path = dir.path().join("nested").join("g.sqlite");
        AppState::new_sqlite(config.clone()).unwrap();
        assert!(config.sqlite_path.exists());
    }

    #[test]
    fn new_sqlite_reports_unusable_paths() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let mut config = GroupHostConfig::for_test("groups.test");
        config.sqlite_path = file.join("g.sqlite");
        assert!(matches!(
            AppState::new_sqlite(config),
            Err(GroupHostError::Storage(_))
        ));
    }
}
