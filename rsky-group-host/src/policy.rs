//! Group-wide authorization: who may act as, read, or administer a group.
//! Distinct from per-space access policy, which the space host evaluates.

use crate::error::{GroupHostError, Result};
use crate::store::lifecycle::GroupStatus;
use crate::store::{LifecycleStore, MembershipStore, ModerationStore};
use async_trait::async_trait;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupAction {
    ReadGroup,
    WriteRecord { collection: String },
    ProxyAsGroup { nsid: String },
    ManageMembers,
    ManageRoles,
    ManageModeration,
    ManageSpaces,
    ManageSettings,
    ManageRecoveryKeys,
    ManageLifecycle,
    IssueGroupToken { space_id: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny { reason: String },
}

impl PolicyDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self::Deny {
            reason: reason.into(),
        }
    }
}

#[async_trait]
pub trait GroupPolicy: Send + Sync {
    async fn can_perform_action(
        &self,
        group_did: &str,
        actor_did: &str,
        action: &GroupAction,
    ) -> Result<PolicyDecision>;

    async fn is_banned(&self, group_did: &str, actor_did: &str) -> Result<bool>;

    /// The subset of `requested` scopes `actor_did` may hold for `group_did`.
    async fn grantable_scopes(
        &self,
        group_did: &str,
        actor_did: &str,
        requested: &[String],
    ) -> Result<Vec<String>>;

    async fn can_write_as_group(
        &self,
        group_did: &str,
        actor_did: &str,
        collection: &str,
    ) -> Result<PolicyDecision> {
        let action = GroupAction::WriteRecord {
            collection: collection.to_string(),
        };
        self.can_perform_action(group_did, actor_did, &action).await
    }

    async fn can_read_as_group(&self, group_did: &str, actor_did: &str) -> Result<PolicyDecision> {
        self.can_perform_action(group_did, actor_did, &GroupAction::ReadGroup)
            .await
    }

    async fn can_proxy_as_group(
        &self,
        group_did: &str,
        actor_did: &str,
        nsid: &str,
    ) -> Result<PolicyDecision> {
        let action = GroupAction::ProxyAsGroup {
            nsid: nsid.to_string(),
        };
        self.can_perform_action(group_did, actor_did, &action).await
    }
}

/// Evaluates against the group's stored state. Fails closed: a member is
/// denied every action until a role grants it.
pub struct DefaultGroupPolicy {
    pub lifecycle: Arc<dyn LifecycleStore>,
    pub membership: Arc<dyn MembershipStore>,
    pub moderation: Arc<dyn ModerationStore>,
}

impl DefaultGroupPolicy {
    pub fn new(
        lifecycle: Arc<dyn LifecycleStore>,
        membership: Arc<dyn MembershipStore>,
        moderation: Arc<dyn ModerationStore>,
    ) -> Self {
        Self {
            lifecycle,
            membership,
            moderation,
        }
    }

    async fn ensure_active(&self, group_did: &str) -> Result<()> {
        let group = self
            .lifecycle
            .get_group(group_did)
            .await?
            .ok_or_else(|| GroupHostError::GroupNotFound(group_did.to_string()))?;
        match group.status {
            GroupStatus::Active => Ok(()),
            _ => Err(GroupHostError::GroupDeactivated(group_did.to_string())),
        }
    }
}

#[async_trait]
impl GroupPolicy for DefaultGroupPolicy {
    async fn can_perform_action(
        &self,
        group_did: &str,
        actor_did: &str,
        action: &GroupAction,
    ) -> Result<PolicyDecision> {
        self.ensure_active(group_did).await?;
        if self.is_banned(group_did, actor_did).await? {
            return Ok(PolicyDecision::deny("actor is banned"));
        }
        if self
            .membership
            .get_member(group_did, actor_did)
            .await?
            .is_none()
        {
            return Ok(PolicyDecision::deny("actor is not a member"));
        }
        Ok(PolicyDecision::deny(format!("no role grants {action:?}")))
    }

    async fn is_banned(&self, group_did: &str, actor_did: &str) -> Result<bool> {
        let now = rsky_common::now();
        Ok(self
            .moderation
            .get_ban(group_did, actor_did)
            .await?
            .is_some_and(|ban| ban.expires_at.is_none_or(|end| end > now)))
    }

    async fn grantable_scopes(
        &self,
        group_did: &str,
        actor_did: &str,
        _requested: &[String],
    ) -> Result<Vec<String>> {
        let action = GroupAction::IssueGroupToken { space_id: None };
        let _ = self
            .can_perform_action(group_did, actor_did, &action)
            .await?;
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{SqliteStores, Stores};

    struct AllowReads;

    #[async_trait]
    impl GroupPolicy for AllowReads {
        async fn can_perform_action(
            &self,
            _group_did: &str,
            _actor_did: &str,
            action: &GroupAction,
        ) -> Result<PolicyDecision> {
            Ok(match action {
                GroupAction::ReadGroup => PolicyDecision::Allow,
                other => PolicyDecision::deny(format!("{other:?}")),
            })
        }
        async fn is_banned(&self, _group_did: &str, _actor_did: &str) -> Result<bool> {
            Ok(false)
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

    #[tokio::test]
    async fn default_methods_route_through_can_perform_action() {
        let p = AllowReads;
        assert!(p.can_read_as_group("g", "a").await.unwrap().is_allowed());
        assert_eq!(
            p.can_write_as_group("g", "a", "app.bsky.feed.post")
                .await
                .unwrap(),
            PolicyDecision::deny("WriteRecord { collection: \"app.bsky.feed.post\" }")
        );
        assert_eq!(
            p.can_proxy_as_group("g", "a", "app.bsky.feed.getTimeline")
                .await
                .unwrap(),
            PolicyDecision::deny("ProxyAsGroup { nsid: \"app.bsky.feed.getTimeline\" }")
        );
        assert!(!p.is_banned("g", "a").await.unwrap());
        assert_eq!(
            p.grantable_scopes("g", "a", &["x".into()]).await.unwrap(),
            vec!["x".to_string()]
        );
    }

    #[tokio::test]
    async fn default_policy_surfaces_store_errors() {
        let s: Stores = SqliteStores::open_in_memory().unwrap().into();
        let p = DefaultGroupPolicy::new(s.lifecycle, s.membership, s.moderation);
        let err = p.can_read_as_group("g", "a").await.unwrap_err();
        assert!(matches!(err, GroupHostError::NotImplemented(_)));
        assert!(p.is_banned("g", "a").await.is_err());
        assert!(p.grantable_scopes("g", "a", &[]).await.is_err());
    }
}
