//! Group-wide authorization: who may act as, read, or administer a group.
//! Distinct from per-space access policy, which the space host evaluates.

use crate::error::{GroupHostError, Result};
use crate::store::lifecycle::GroupStatus;
use crate::store::membership::Role;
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

/// The group actions a role may permit, one per [`GroupAction`]. A
/// permission ending in `*` covers every permission it prefixes.
pub mod permissions {
    pub const READ: &str = "group.read";
    pub const WRITE_RECORD: &str = "record.write:";
    pub const PROXY: &str = "proxy:";
    pub const MEMBERS: &str = "members.manage";
    pub const ROLES: &str = "roles.manage";
    pub const MODERATION: &str = "mod.manage";
    pub const SPACES: &str = "spaces.manage";
    pub const SETTINGS: &str = "settings.manage";
    pub const RECOVERY_KEYS: &str = "recovery.manage";
    pub const LIFECYCLE: &str = "lifecycle.manage";
    pub const ISSUE_TOKEN: &str = "token.issue";

    pub const MEMBER: &[&str] = &[READ, ISSUE_TOKEN];
    pub const MODERATOR: &[&str] = &[READ, ISSUE_TOKEN, MODERATION, MEMBERS];
}

/// The permission that allows `action`.
pub fn permission_for(action: &GroupAction) -> String {
    use permissions::*;
    match action {
        GroupAction::ReadGroup => READ.into(),
        GroupAction::WriteRecord { collection } => format!("{WRITE_RECORD}{collection}"),
        GroupAction::ProxyAsGroup { nsid } => format!("{PROXY}{nsid}"),
        GroupAction::ManageMembers => MEMBERS.into(),
        GroupAction::ManageRoles => ROLES.into(),
        GroupAction::ManageModeration => MODERATION.into(),
        GroupAction::ManageSpaces => SPACES.into(),
        GroupAction::ManageSettings => SETTINGS.into(),
        GroupAction::ManageRecoveryKeys => RECOVERY_KEYS.into(),
        GroupAction::ManageLifecycle => LIFECYCLE.into(),
        GroupAction::IssueGroupToken { .. } => ISSUE_TOKEN.into(),
    }
}

/// Whether holding `held` (a scope or permission) grants `wanted`.
pub fn covers(held: &str, wanted: &str) -> bool {
    match held.strip_suffix('*') {
        Some(prefix) => wanted.starts_with(prefix),
        None => held == wanted,
    }
}

/// The roles `actor_did` holds in `group_did`, or `None` if not a member.
/// A role id with no definition grants nothing.
pub async fn held_roles(
    membership: &dyn MembershipStore,
    group_did: &str,
    actor_did: &str,
) -> Result<Option<Vec<Role>>> {
    let Some(member) = membership.get_member(group_did, actor_did).await? else {
        return Ok(None);
    };
    let mut roles = Vec::with_capacity(member.roles.len());
    for id in &member.roles {
        roles.extend(membership.get_role(group_did, id).await?);
    }
    Ok(Some(roles))
}

pub fn is_configurer(roles: &[Role]) -> bool {
    roles.iter().any(|r| r.is_configurer)
}

/// Whether `roles` together permit `permission`.
pub fn roles_permit(roles: &[Role], permission: &str) -> bool {
    is_configurer(roles)
        || roles
            .iter()
            .flat_map(|r| &r.permissions)
            .any(|p| covers(p, permission))
}

/// Whether `roles` together hold `scope`.
pub fn roles_hold_scope(roles: &[Role], scope: &str) -> bool {
    roles
        .iter()
        .flat_map(|r| &r.scopes)
        .any(|h| covers(h, scope))
}

/// Each requested scope the roles hold, and for each they hold only in part,
/// the narrower scopes they do hold within it.
pub fn narrow_scopes(roles: &[Role], requested: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: &String| {
        if !out.contains(s) {
            out.push(s.clone());
        }
    };
    for want in requested {
        if roles_hold_scope(roles, want) {
            push(want);
            continue;
        }
        roles
            .iter()
            .flat_map(|r| &r.scopes)
            .filter(|held| covers(want, held))
            .for_each(&mut push);
    }
    out
}

/// Evaluates against the group's stored state. Fails closed: a member is
/// denied every action until a role grants it, and a banned account is
/// denied everything.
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

    /// The roles of an active, unbanned member, or why there are none.
    async fn standing(
        &self,
        group_did: &str,
        actor_did: &str,
    ) -> Result<std::result::Result<Vec<Role>, PolicyDecision>> {
        self.ensure_active(group_did).await?;
        if self.is_banned(group_did, actor_did).await? {
            return Ok(Err(PolicyDecision::deny("actor is banned")));
        }
        Ok(
            match held_roles(self.membership.as_ref(), group_did, actor_did).await? {
                Some(roles) => Ok(roles),
                None => Err(PolicyDecision::deny("actor is not a member")),
            },
        )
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
        let roles = match self.standing(group_did, actor_did).await? {
            Ok(roles) => roles,
            Err(denied) => return Ok(denied),
        };
        Ok(if roles_permit(&roles, &permission_for(action)) {
            PolicyDecision::Allow
        } else {
            PolicyDecision::deny(format!("no role grants {action:?}"))
        })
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
        requested: &[String],
    ) -> Result<Vec<String>> {
        let roles = match self.standing(group_did, actor_did).await? {
            Ok(roles) => roles,
            Err(_) => return Ok(Vec::new()),
        };
        if is_configurer(&roles) {
            return Ok(requested.to_vec());
        }
        if !roles_permit(&roles, permissions::ISSUE_TOKEN) {
            return Ok(Vec::new());
        }
        Ok(narrow_scopes(&roles, requested))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::test_support::{groups_with, Fixture};
    use crate::store::membership::{ADMIN_ROLE, MEMBER_ROLE, MODERATOR_ROLE};
    use crate::store::moderation::Ban;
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
        assert!(!p.is_banned("g", "a").await.unwrap());
        assert!(p.grantable_scopes("g", "a", &[]).await.is_err());
    }

    const G: &str = "did:plc:group";
    const ADMIN: &str = "did:plc:admin";
    const MODERATOR: &str = "did:plc:moderator";
    const MEMBER: &str = "did:plc:member";
    const STRANGER: &str = "did:plc:stranger";
    const BANNED: &str = "did:plc:banned";
    const POSTER: &str = "did:plc:poster";

    async fn policy() -> (Fixture, DefaultGroupPolicy) {
        let f = Fixture::new().await;
        f.member(ADMIN, &[ADMIN_ROLE]).await;
        f.member(MODERATOR, &[MODERATOR_ROLE]).await;
        f.member(MEMBER, &[MEMBER_ROLE]).await;
        f.member(BANNED, &[ADMIN_ROLE]).await;
        f.member(POSTER, &["poster", "undefined"]).await;
        f.stores
            .membership
            .save_role(Role {
                group_did: G.into(),
                id: "poster".into(),
                name: "Poster".into(),
                permissions: vec![
                    permissions::ISSUE_TOKEN.into(),
                    format!("{}app.bsky.feed.*", permissions::WRITE_RECORD),
                ],
                scopes: vec!["repo:app.bsky.feed.post".into(), "rpc:app.bsky.*".into()],
                assignable: true,
                is_configurer: false,
                created_at: rsky_common::now(),
            })
            .await
            .unwrap();
        f.stores
            .moderation
            .put_ban(Ban {
                group_did: G.into(),
                actor_did: BANNED.into(),
                reason: None,
                created_by: ADMIN.into(),
                created_at: rsky_common::now(),
                expires_at: None,
            })
            .await
            .unwrap();
        let p = DefaultGroupPolicy::new(
            f.stores.lifecycle.clone(),
            f.stores.membership.clone(),
            f.stores.moderation.clone(),
        );
        (f, p)
    }

    #[tokio::test]
    async fn allow_deny_matrix() {
        let (_f, p) = policy().await;
        let write = GroupAction::WriteRecord {
            collection: "app.bsky.feed.post".into(),
        };
        let token = GroupAction::IssueGroupToken { space_id: None };
        let cases: &[(&str, &GroupAction, bool)] = &[
            (ADMIN, &GroupAction::ManageLifecycle, true),
            (ADMIN, &GroupAction::ManageRoles, true),
            (ADMIN, &write, true),
            (MODERATOR, &GroupAction::ManageModeration, true),
            (MODERATOR, &GroupAction::ManageMembers, true),
            (MODERATOR, &GroupAction::ReadGroup, true),
            (MODERATOR, &GroupAction::ManageRoles, false),
            (MODERATOR, &GroupAction::ManageSettings, false),
            (MEMBER, &GroupAction::ReadGroup, true),
            (MEMBER, &token, true),
            (MEMBER, &write, false),
            (MEMBER, &GroupAction::ManageModeration, false),
            (POSTER, &write, true),
            (POSTER, &GroupAction::ReadGroup, false),
            (STRANGER, &GroupAction::ReadGroup, false),
            (BANNED, &GroupAction::ReadGroup, false),
        ];
        for (actor, action, allowed) in cases {
            let d = p.can_perform_action(G, actor, action).await.unwrap();
            assert_eq!(d.is_allowed(), *allowed, "{actor} {action:?}: {d:?}");
        }
        assert_eq!(
            p.can_read_as_group(G, BANNED).await.unwrap(),
            PolicyDecision::deny("actor is banned")
        );
        assert_eq!(
            p.can_read_as_group(G, STRANGER).await.unwrap(),
            PolicyDecision::deny("actor is not a member")
        );
    }

    #[tokio::test]
    async fn unknown_and_deactivated_groups_error() {
        let (f, p) = policy().await;
        assert!(matches!(
            p.can_read_as_group("did:plc:nope", ADMIN).await,
            Err(GroupHostError::GroupNotFound(_))
        ));
        f.deactivate(G);
        assert!(matches!(
            p.can_read_as_group(G, ADMIN).await,
            Err(GroupHostError::GroupDeactivated(_))
        ));
        assert!(matches!(
            p.grantable_scopes(G, ADMIN, &[]).await,
            Err(GroupHostError::GroupDeactivated(_))
        ));
    }

    #[tokio::test]
    async fn expired_bans_lapse() {
        let (f, p) = policy().await;
        f.stores
            .moderation
            .put_ban(Ban {
                group_did: G.into(),
                actor_did: MEMBER.into(),
                reason: None,
                created_by: ADMIN.into(),
                created_at: rsky_common::now(),
                expires_at: Some("2000-01-01T00:00:00.000Z".into()),
            })
            .await
            .unwrap();
        assert!(!p.is_banned(G, MEMBER).await.unwrap());
        assert!(p.can_read_as_group(G, MEMBER).await.unwrap().is_allowed());
    }

    #[tokio::test]
    async fn grantable_scopes_narrow_to_held() {
        let (_f, p) = policy().await;
        let req = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            p.grantable_scopes(
                G,
                POSTER,
                &req(&["repo:*", "rpc:app.bsky.feed.getTimeline", "blob:*/*"])
            )
            .await
            .unwrap(),
            req(&["repo:app.bsky.feed.post", "rpc:app.bsky.feed.getTimeline"])
        );
        assert_eq!(
            p.grantable_scopes(G, POSTER, &req(&["repo:*", "repo:app.bsky.feed.post"]))
                .await
                .unwrap(),
            req(&["repo:app.bsky.feed.post"])
        );
        assert_eq!(
            p.grantable_scopes(G, ADMIN, &req(&["anything"]))
                .await
                .unwrap(),
            req(&["anything"])
        );
        assert!(p
            .grantable_scopes(G, MEMBER, &req(&["repo:*"]))
            .await
            .unwrap()
            .is_empty());
        assert!(p
            .grantable_scopes(G, MODERATOR, &req(&["repo:*"]))
            .await
            .unwrap()
            .is_empty());
        for actor in [STRANGER, BANNED] {
            assert!(p
                .grantable_scopes(G, actor, &req(&["repo:*"]))
                .await
                .unwrap()
                .is_empty());
        }
    }

    #[tokio::test]
    async fn roles_without_token_permission_grant_no_scopes() {
        let f = Fixture::new().await;
        f.member(MEMBER, &["scoped"]).await;
        f.stores
            .membership
            .save_role(Role {
                group_did: G.into(),
                id: "scoped".into(),
                name: "Scoped".into(),
                permissions: vec![],
                scopes: vec!["repo:*".into()],
                assignable: true,
                is_configurer: false,
                created_at: rsky_common::now(),
            })
            .await
            .unwrap();
        let p = DefaultGroupPolicy::new(
            groups_with(&[G]),
            f.stores.membership.clone(),
            f.stores.moderation.clone(),
        );
        assert!(p
            .grantable_scopes(G, MEMBER, &["repo:*".into()])
            .await
            .unwrap()
            .is_empty());
    }

    #[test]
    fn coverage_and_permission_names() {
        assert!(covers("repo:*", "repo:app.bsky.feed.post"));
        assert!(covers("*", "anything"));
        assert!(!covers("repo:app", "repo:app.bsky"));
        assert_eq!(
            permission_for(&GroupAction::ProxyAsGroup { nsid: "a.b".into() }),
            "proxy:a.b"
        );
        for (action, perm) in [
            (GroupAction::ManageSpaces, permissions::SPACES),
            (GroupAction::ManageRecoveryKeys, permissions::RECOVERY_KEYS),
            (GroupAction::ManageSettings, permissions::SETTINGS),
        ] {
            assert_eq!(permission_for(&action), perm);
        }
    }
}
