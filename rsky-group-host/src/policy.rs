//! Group-wide authorization: who may act as, read, or administer a group.
//! Distinct from per-space access policy, which the space host evaluates.

use crate::error::{GroupHostError, Result};
use crate::oauth::scopes::Scope;
use crate::store::lifecycle::GroupStatus;
use crate::store::{LifecycleStore, MembershipStore, ModerationStore};
use async_trait::async_trait;
use std::collections::BTreeSet;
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

pub const NS: &str = "org.atgrp";

/// Every role, as a role's `assignable` names them: those made later too.
pub const EVERY_ROLE: &str = "*";

/// The actions the host's methods ask about.
pub const ACTIONS: [&str; 11] = [
    "mod.read",
    "mod.resolve",
    "label",
    "invite",
    "admit",
    "eject",
    "role.assign",
    "space.create",
    "space.configure",
    "space.delete",
    "group.configure",
];

/// The actions `org.atgrp.authModerate` gives.
pub const MODERATES: [&str; 6] = [
    "mod.read",
    "mod.resolve",
    "invite",
    "admit",
    "eject",
    "role.assign",
];

const LABEL: &str = "com.atproto.label.record";

/// The actions a host method's `rpc:` scope grants, by method.
const BY_METHOD: [(&str, &str); 2] = [
    ("listModSubjects", "mod.read"),
    ("resolveModSubject", "mod.resolve"),
];

/// The scope that grants each action.
pub fn scope_of(action: &str) -> Option<String> {
    let rpc = |method: &str| format!("rpc:{NS}.{method}?aud=*");
    let membership = |write: &str| {
        format!("space:{NS}.members?skey=self&collection={NS}.membership&action={write}")
    };
    Some(match action {
        "group.configure" => format!("include:{NS}.authManageGroup"),
        "space.create" => "space:*?manage=create".into(),
        "space.delete" => "space:*?manage=delete".into(),
        "space.configure" => "space:*?manage=update".into(),
        "admit" => membership("create"),
        "role.assign" => membership("update"),
        "eject" => membership("delete"),
        "invite" => format!(
            "space:{NS}.invites?authority=*&skey=self&collection={NS}.invite&action=read_self&action=create&action=update&action=delete"
        ),
        "mod.read" => rpc("listModSubjects"),
        "mod.resolve" => rpc("resolveModSubject"),
        "label" => format!("space:*?collection={LABEL}"),
        _ => return None,
    })
}

/// The values of `name` in a scope's query.
fn query<'a>(scope: &'a str, name: &str) -> Vec<&'a str> {
    let q = scope.split_once('?').map_or("", |(_, q)| q);
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| *k == name)
        .map(|(_, v)| v)
        .collect()
}

/// What a space scope lets its holder do of writing memberships.
fn membership_actions(scope: &str, out: &mut BTreeSet<&'static str>) {
    let Some(rest) = scope.strip_prefix("space:") else {
        return;
    };
    let kind = rest.split('?').next().unwrap_or_default();
    let members = kind == "*" || kind == format!("{NS}.members");
    if !members || !query(scope, "manage").is_empty() {
        return;
    }
    let collections = query(scope, "collection");
    let membership = format!("{NS}.membership");
    let any = collections.is_empty() || collections.contains(&"*");
    if !any && !collections.contains(&membership.as_str()) {
        return;
    }
    let named = query(scope, "action");
    for (write, action) in [
        ("create", "admit"),
        ("update", "role.assign"),
        ("delete", "eject"),
    ] {
        if named.is_empty() || named.contains(&write) {
            out.insert(action);
        }
    }
}

/// What these scopes let their holder do. A scope that is none of the
/// host's grants nothing.
pub fn actions_of(scopes: &[String]) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    for scope in scopes {
        membership_actions(scope, &mut out);
        if *scope == format!("include:{NS}.authManageGroup") {
            out.extend(MODERATES);
            out.insert("group.configure");
        } else if *scope == format!("include:{NS}.authModerate") {
            out.extend(MODERATES);
        } else if let Some(rpc) = scope.strip_prefix("rpc:") {
            let method = rpc.split('?').next().unwrap_or_default();
            if let Some((_, action)) = BY_METHOD
                .iter()
                .find(|(m, _)| method == format!("{NS}.{m}"))
            {
                out.insert(*action);
            }
        } else if scope.starts_with(&format!("space:{NS}.invites?")) {
            if query(scope, "collection").contains(&format!("{NS}.invite").as_str()) {
                out.insert("invite");
            }
        } else if scope.starts_with("space:*") {
            let manage = query(scope, "manage");
            for (op, action) in [
                ("create", "space.create"),
                ("update", "space.configure"),
                ("delete", "space.delete"),
            ] {
                if manage.contains(&op) {
                    out.insert(action);
                }
            }
            if !manage.is_empty() {
                continue;
            }
            let collections = query(scope, "collection");
            if collections.is_empty() || collections.contains(&"*") || collections.contains(&LABEL)
            {
                out.insert("label");
            }
        }
    }
    out
}

/// A role's group-wide grant: its scopes and the roles its holders may
/// assign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub role: String,
    pub scopes: Vec<String>,
    pub assignable: Vec<String>,
}

impl Grant {
    /// A grant of `actions` and the public-repo `collections`.
    pub fn with(role: &str, actions: &[&str], assignable: &[&str], collections: &[&str]) -> Grant {
        let mut scopes: Vec<String> = actions.iter().filter_map(|a| scope_of(a)).collect();
        scopes.extend(collections.iter().map(|c| format!("repo:{c}")));
        Grant {
            role: role.into(),
            scopes,
            assignable: assignable.iter().map(|r| r.to_string()).collect(),
        }
    }
}

/// Whether `assignable`, a union of roles' lists, covers `role`.
pub fn assigns(assignable: &BTreeSet<String>, role: &str) -> bool {
    assignable.contains(EVERY_ROLE) || assignable.contains(role)
}

fn theirs<'a>(grants: &'a [Grant], roles: &'a [String]) -> impl Iterator<Item = &'a Grant> {
    grants.iter().filter(|g| roles.contains(&g.role))
}

/// Every action a holder of `roles` has, by union.
pub fn actions_for(grants: &[Grant], roles: &[String]) -> BTreeSet<&'static str> {
    let scopes: Vec<String> = theirs(grants, roles)
        .flat_map(|g| g.scopes.clone())
        .collect();
    actions_of(&scopes)
}

/// The scopes holders of `roles` hold across the group, by union.
pub fn held_scopes(grants: &[Grant], roles: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in theirs(grants, roles).flat_map(|g| &g.scopes) {
        if !out.contains(s) {
            out.push(s.clone());
        }
    }
    out
}

/// The roles holders of `roles` may give or take, for `action`, or for
/// any if none is named.
pub fn assignable(grants: &[Grant], roles: &[String], action: Option<&str>) -> BTreeSet<String> {
    theirs(grants, roles)
        .filter(|g| action.is_none_or(|a| actions_of(&g.scopes).contains(a)))
        .flat_map(|g| g.assignable.iter().cloned())
        .collect()
}

const SEGMENT_ENDS: [char; 7] = ['.', ':', '/', '?', '&', '=', '*'];

/// Whether holding `held` (a scope, a collection, or a label value)
/// grants `wanted`. A trailing `*` covers what it prefixes, but only at a
/// segment boundary: `app.bsky*` covers `app.bsky` and `app.bsky.feed`,
/// never `app.bskyevil`.
pub fn covers(held: &str, wanted: &str) -> bool {
    let Some(prefix) = held.strip_suffix('*') else {
        return held == wanted;
    };
    let Some(rest) = wanted.strip_prefix(prefix) else {
        return false;
    };
    prefix.is_empty()
        || prefix.ends_with(SEGMENT_ENDS)
        || rest.is_empty()
        || rest.starts_with(SEGMENT_ENDS)
}

/// Expands one of the host's own permission sets (`include:org.atgrp.auth*`)
/// into the concrete scopes its lexicon grants.
pub fn expand_permission_set(scope: &str) -> Option<&'static [&'static str]> {
    const PROFILE: &[&str] = &[
        "space:org.atgrp.meta?authority=self&skey=self&collection=org.atgrp.profile&collection=org.atgrp.rule&action=read&action=create&action=update&action=delete",
    ];
    const MODERATE: &[&str] = &[
        "space:org.atgrp.meta?authority=self&skey=self&collection=com.atproto.label.record&action=read&action=create&action=update&action=delete",
        "space:org.atgrp.members?authority=self&skey=self&collection=org.atgrp.membership&collection=com.atproto.label.record&action=read&action=create&action=update&action=delete",
        "space:org.atgrp.invites?authority=*&skey=self&collection=org.atgrp.invite&action=read_self&action=create&action=update&action=delete",
        "rpc:org.atgrp.listJoinRequests?aud=*",
        "rpc:org.atgrp.denyJoinRequest?aud=*",
        "rpc:org.atgrp.internal.listInvites?aud=*",
        "rpc:org.atgrp.listModSubjects?aud=*",
        "rpc:org.atgrp.getModSubjectHistory?aud=*",
        "rpc:org.atgrp.internal.getModSubjectBlob?aud=*",
        "rpc:org.atgrp.resolveModSubject?aud=*",
    ];
    const MANAGE_GROUP: &[&str] = &[
        "space:org.atgrp.meta?authority=self&skey=self&collection=org.atgrp.profile&collection=org.atgrp.rule&collection=org.atgrp.labeler&collection=com.atproto.label.record&action=read&action=create&action=update&action=delete",
        "space:org.atgrp.meta?authority=self&skey=self&manage=update",
        "space:org.atgrp.members?authority=self&skey=self&collection=org.atgrp.role&collection=org.atgrp.membership&collection=com.atproto.label.record&action=read&action=create&action=update&action=delete",
        "space:org.atgrp.members?authority=self&skey=self&manage=update",
        "space:org.atgrp.invites?authority=*&skey=self&collection=org.atgrp.invite&action=read_self&action=create&action=update&action=delete",
        "rpc:org.atgrp.listJoinRequests?aud=*",
        "rpc:org.atgrp.denyJoinRequest?aud=*",
        "rpc:org.atgrp.internal.listInvites?aud=*",
        "rpc:org.atgrp.listModSubjects?aud=*",
        "rpc:org.atgrp.getModSubjectHistory?aud=*",
        "rpc:org.atgrp.internal.getModSubjectBlob?aud=*",
        "rpc:org.atgrp.resolveModSubject?aud=*",
    ];
    match scope {
        "include:org.atgrp.authManageProfile" => Some(PROFILE),
        "include:org.atgrp.authModerate" => Some(MODERATE),
        "include:org.atgrp.authManageGroup" => Some(MANAGE_GROUP),
        _ => None,
    }
}

fn parse_grant_scope(raw: &str) -> Option<Scope> {
    space_grant(raw).or_else(|| Scope::parse(raw))
}

fn single_scope_covers(held: &str, wanted: &str) -> bool {
    if covers(held, wanted) {
        return true;
    }
    match (parse_grant_scope(held), parse_grant_scope(wanted)) {
        (Some(h), Some(w)) => h.covers(&w),
        _ => false,
    }
}

/// Whether the union of `held` scopes covers every permission in `wanted`,
/// expanding the host's own permission sets on both sides.
pub fn covers_scope(held: &[String], wanted: &str) -> bool {
    if held.iter().any(|h| single_scope_covers(h, wanted)) {
        return true;
    }
    let mut expanded_held: Vec<&str> = Vec::with_capacity(held.len());
    for h in held {
        expanded_held.push(h.as_str());
        if let Some(parts) = expand_permission_set(h) {
            expanded_held.extend(parts.iter().copied());
        }
    }
    let wanted_parts: Vec<&str> = match expand_permission_set(wanted) {
        Some(parts) => parts.to_vec(),
        None => vec![wanted],
    };
    wanted_parts
        .iter()
        .all(|w| expanded_held.iter().any(|h| single_scope_covers(h, w)))
}

/// Each requested scope `held` covers, and for each it covers only in
/// part, the narrower held scopes within it.
pub fn narrow_scopes(held: &[String], requested: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: &String| {
        if !out.contains(s) {
            out.push(s.clone());
        }
    };
    for want in requested {
        if covers_scope(held, want) {
            push(want);
            continue;
        }
        held.iter()
            .filter(|h| covers_scope(std::slice::from_ref(want), h))
            .for_each(&mut push);
    }
    out
}

/// The part of a scope before its query, after its resource prefix.
fn resource<'a>(scope: &'a str, prefix: &str) -> Option<&'a str> {
    scope
        .strip_prefix(prefix)
        .map(|r| r.split('?').next().unwrap_or_default())
}

/// The actions any of which allow `action`; empty for one membership
/// alone allows.
fn actions_allowing(action: &GroupAction) -> &'static [&'static str] {
    match action {
        GroupAction::ManageMembers => &["admit", "eject", "role.assign", "invite"],
        GroupAction::ManageModeration => &["mod.resolve"],
        GroupAction::ManageSpaces => &["space.create", "space.configure", "space.delete"],
        GroupAction::ManageRoles
        | GroupAction::ManageSettings
        | GroupAction::ManageRecoveryKeys
        | GroupAction::ManageLifecycle => &["group.configure"],
        GroupAction::ReadGroup
        | GroupAction::IssueGroupToken { .. }
        | GroupAction::WriteRecord { .. }
        | GroupAction::ProxyAsGroup { .. } => &[],
    }
}

/// A role's grant of writes in spaces as a token scope: one naming no
/// actions lets its holder write records there, as well as read them.
fn space_grant(held: &str) -> Option<Scope> {
    let mut scope = Scope::parse(held)?;
    if scope.resource != "space" || scope.dims.contains_key("manage") {
        return None;
    }
    scope
        .dims
        .entry("action".into())
        .or_insert_with(|| SPACE_WRITES.map(String::from).to_vec());
    Some(scope)
}

const SPACE_WRITES: [&str; 4] = ["read", "create", "update", "delete"];

/// The part of each requested space scope that the `held` role grants
/// allow, as token scopes.
pub fn space_grants(held: &[String], requested: &[String]) -> Vec<String> {
    let grants: Vec<Scope> = held.iter().filter_map(|h| space_grant(h)).collect();
    requested
        .iter()
        .filter_map(|r| Scope::parse(r))
        .filter(|r| r.resource == "space")
        .flat_map(|r| {
            grants
                .iter()
                .filter_map(move |g| r.intersect(g))
                .collect::<Vec<_>>()
        })
        .map(|s| s.to_string())
        .collect()
}

/// Whether a member holding `roles` under `grants` may do `action`.
pub fn permits(grants: &[Grant], roles: &[String], action: &GroupAction) -> bool {
    let held = held_scopes(grants, roles);
    let by_resource = |prefix: &str, wanted: &str| {
        held.iter()
            .filter_map(|s| resource(s, prefix))
            .any(|r| covers(r, wanted))
    };
    match action {
        GroupAction::ReadGroup | GroupAction::IssueGroupToken { .. } => true,
        GroupAction::WriteRecord { collection } => by_resource("repo:", collection),
        GroupAction::ProxyAsGroup { nsid } => by_resource("rpc:", nsid),
        other => {
            let have = actions_for(grants, roles);
            actions_allowing(other).iter().any(|a| have.contains(a))
        }
    }
}

/// Whether `expires_at`, an RFC 3339 time, has not yet passed; one that
/// cannot be read has.
pub fn still_running(expires_at: Option<&str>) -> bool {
    expires_at.is_none_or(|end| {
        chrono::DateTime::parse_from_rfc3339(end).is_ok_and(|end| end > chrono::Utc::now())
    })
}

/// Whether a ban ending at `expires_at` still holds; one whose end cannot
/// be read does.
pub fn ban_still_running(expires_at: Option<&str>) -> bool {
    expires_at.is_none_or(|end| {
        chrono::DateTime::parse_from_rfc3339(end).map_or(true, |end| end > chrono::Utc::now())
    })
}

/// Evaluates against the group's stored state. Fails closed: a banned
/// account, or one not a member, is denied everything, and a member is
/// denied what no role of theirs grants.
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

    /// The grants and roles of an active, unbanned member, or why there
    /// are none.
    async fn standing(
        &self,
        group_did: &str,
        actor_did: &str,
    ) -> Result<std::result::Result<(Vec<Grant>, Vec<String>), PolicyDecision>> {
        self.ensure_active(group_did).await?;
        if self.is_banned(group_did, actor_did).await? {
            return Ok(Err(PolicyDecision::deny("actor is banned")));
        }
        let Some(member) = self.membership.get_member(group_did, actor_did).await? else {
            return Ok(Err(PolicyDecision::deny("actor is not a member")));
        };
        let grants = self.membership.grants(group_did).await?;
        Ok(Ok((grants, member.roles)))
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
        let (grants, roles) = match self.standing(group_did, actor_did).await? {
            Ok(standing) => standing,
            Err(denied) => return Ok(denied),
        };
        Ok(if permits(&grants, &roles, action) {
            PolicyDecision::Allow
        } else {
            PolicyDecision::deny(format!("no role grants {action:?}"))
        })
    }

    async fn is_banned(&self, group_did: &str, actor_did: &str) -> Result<bool> {
        Ok(self
            .moderation
            .get_ban(group_did, actor_did)
            .await?
            .is_some_and(|ban| ban_still_running(ban.expires_at.as_deref())))
    }

    async fn grantable_scopes(
        &self,
        group_did: &str,
        actor_did: &str,
        requested: &[String],
    ) -> Result<Vec<String>> {
        Ok(match self.standing(group_did, actor_did).await? {
            Ok((grants, roles)) => {
                let held = held_scopes(&grants, &roles);
                let mut granted = narrow_scopes(&held, requested);
                for scope in space_grants(&held, requested) {
                    if !granted.contains(&scope) {
                        granted.push(scope);
                    }
                }
                granted
            }
            Err(_) => Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::test_support::{Fixture, G};
    use crate::store::membership::{ADMIN_ROLE, MEMBER_ROLE};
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
        assert!(matches!(err, GroupHostError::GroupNotFound(_)));
        assert!(!p.is_banned("g", "a").await.unwrap());
        assert!(p.grantable_scopes("g", "a", &[]).await.is_err());
    }

    const ADMIN: &str = "did:plc:admin";
    const MODERATOR: &str = "did:plc:moderator";
    const MEMBER: &str = "did:plc:member";
    const STRANGER: &str = "did:plc:stranger";
    const BANNED: &str = "did:plc:banned";
    const POSTER: &str = "did:plc:poster";

    fn ban(did: &str, expires_at: Option<&str>) -> Ban {
        Ban {
            group_did: G.into(),
            actor_did: did.into(),
            reason: None,
            created_by: ADMIN.into(),
            created_at: rsky_common::now(),
            expires_at: expires_at.map(String::from),
        }
    }

    async fn policy() -> (Fixture, DefaultGroupPolicy) {
        let f = Fixture::new().await;
        f.moderator_role().await;
        f.role(
            "poster",
            &[
                "repo:app.bsky.feed.post",
                "rpc:app.bsky.*?aud=*",
                "repo:app.bsky.graph*",
            ],
            &[],
        )
        .await;
        f.member(ADMIN, &[ADMIN_ROLE, MEMBER_ROLE]).await;
        f.member(MODERATOR, &["moderator", MEMBER_ROLE]).await;
        f.member(MEMBER, &[MEMBER_ROLE]).await;
        f.member(BANNED, &[ADMIN_ROLE, MEMBER_ROLE]).await;
        f.member(POSTER, &["poster", MEMBER_ROLE, "undefined"])
            .await;
        f.stores
            .moderation
            .put_ban(ban(BANNED, None))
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
        let write = |c: &str| GroupAction::WriteRecord {
            collection: c.into(),
        };
        let proxy = |n: &str| GroupAction::ProxyAsGroup { nsid: n.into() };
        let token = GroupAction::IssueGroupToken { space_id: None };
        let cases: Vec<(&str, GroupAction, bool)> = vec![
            (ADMIN, GroupAction::ManageLifecycle, true),
            (ADMIN, GroupAction::ManageRoles, true),
            (ADMIN, GroupAction::ManageSpaces, true),
            (ADMIN, write("app.bsky.feed.post"), true),
            (MODERATOR, GroupAction::ManageModeration, true),
            (MODERATOR, GroupAction::ManageMembers, true),
            (MODERATOR, GroupAction::ReadGroup, true),
            (MODERATOR, GroupAction::ManageRoles, false),
            (MODERATOR, GroupAction::ManageSettings, false),
            (MODERATOR, GroupAction::ManageSpaces, false),
            (MEMBER, GroupAction::ReadGroup, true),
            (MEMBER, token.clone(), true),
            (MEMBER, write("app.bsky.feed.post"), false),
            (MEMBER, GroupAction::ManageModeration, false),
            (POSTER, write("app.bsky.feed.post"), true),
            (POSTER, write("app.bsky.feed.like"), false),
            (POSTER, write("app.bsky.graph.follow"), true),
            (POSTER, write("app.bsky.graphevil"), false),
            (POSTER, proxy("app.bsky.feed.getTimeline"), true),
            (POSTER, proxy("app.bskyevil.getTimeline"), false),
            (STRANGER, GroupAction::ReadGroup, false),
            (BANNED, GroupAction::ReadGroup, false),
            (BANNED, GroupAction::ManageRoles, false),
        ];
        for (actor, action, allowed) in cases {
            let d = p.can_perform_action(G, actor, &action).await.unwrap();
            assert_eq!(d.is_allowed(), allowed, "{actor} {action:?}: {d:?}");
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
        f.deactivate(G).await;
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
    async fn expired_bans_lapse_and_unreadable_ones_hold() {
        let (f, p) = policy().await;
        let m = &f.stores.moderation;
        m.put_ban(ban(MEMBER, Some("2000-01-01T00:00:00.000Z")))
            .await
            .unwrap();
        assert!(!p.is_banned(G, MEMBER).await.unwrap());
        assert!(p.can_read_as_group(G, MEMBER).await.unwrap().is_allowed());
        m.put_ban(ban(MEMBER, Some("2999-01-01T00:00:00.000Z")))
            .await
            .unwrap();
        assert!(p.is_banned(G, MEMBER).await.unwrap());
        m.put_ban(ban(MEMBER, Some("garbage"))).await.unwrap();
        assert!(p.is_banned(G, MEMBER).await.unwrap());
    }

    #[test]
    fn space_grants_meet_requests_dimension_by_dimension() {
        let held = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let asked = held(&[
            "space:at://did:plc:g/space/a.b/c?action=read&action=create",
            "repo:*",
        ]);
        let granted = space_grants(
            &held(&["space:*?collection=x.y", "space:*?manage=update", "repo:*"]),
            &asked,
        );
        assert_eq!(granted.len(), 1, "{granted:?}");
        let granted = Scope::parse(&granted[0]).unwrap();
        let wanted =
            Scope::parse("space:at://did:plc:g/space/a.b/c?action=create&collection=x.y").unwrap();
        assert!(granted.covers(&wanted));
        let other =
            Scope::parse("space:at://did:plc:g/space/a.b/c?action=create&collection=z").unwrap();
        assert!(!granted.covers(&other));
        assert!(space_grants(&held(&["space:*?manage=update"]), &asked).is_empty());
    }

    #[tokio::test]
    async fn grantable_scopes_narrow_to_held() {
        let (_f, p) = policy().await;
        let req = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            p.grantable_scopes(G, POSTER, &req(&["repo:*", "blob:*/*"]))
                .await
                .unwrap(),
            req(&["repo:app.bsky.feed.post", "repo:app.bsky.graph*"])
        );
        assert_eq!(
            p.grantable_scopes(
                G,
                POSTER,
                &req(&["repo:app.bsky.graph.follow", "repo:app.bsky.graphevil"])
            )
            .await
            .unwrap(),
            req(&["repo:app.bsky.graph.follow"])
        );
        assert_eq!(
            p.grantable_scopes(G, ADMIN, &req(&["repo:app.bsky.feed.post"]))
                .await
                .unwrap(),
            req(&["repo:app.bsky.feed.post"])
        );
        assert!(p
            .grantable_scopes(G, MEMBER, &req(&["repo:*"]))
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

    #[test]
    fn wildcards_stop_at_segment_boundaries() {
        assert!(covers("repo:*", "repo:app.bsky.feed.post"));
        assert!(covers("*", "anything"));
        assert!(covers("app.bsky*", "app.bsky"));
        assert!(covers("app.bsky*", "app.bsky.feed"));
        assert!(!covers("app.bsky*", "app.bskyevil"));
        assert!(covers("app.bsky.*", "app.bsky.feed"));
        assert!(!covers("app.bsky.*", "app.bskyevil"));
        assert!(covers("space:*?collection=*", "space:*?collection=app.x"));
        assert!(!covers("repo:app", "repo:app.bsky"));
        assert!(!covers("nsfw*", "nsfwx"));
        assert!(covers("nsfw*", "nsfw:graphic"));
    }

    #[test]
    fn scopes_map_to_upstream_actions() {
        for action in ACTIONS {
            let scope = scope_of(action).unwrap();
            assert!(actions_of(&[scope]).contains(action), "{action}");
        }
        assert!(scope_of("nope").is_none());
        let manage = actions_of(&["include:org.atgrp.authManageGroup".into()]);
        assert!(manage.contains("group.configure") && manage.contains("mod.read"));
        let moderate = actions_of(&["include:org.atgrp.authModerate".into()]);
        assert!(!moderate.contains("group.configure") && moderate.contains("eject"));
        let every = actions_of(&["space:*".into()]);
        assert!(every.contains("label") && every.contains("admit"));
        assert!(actions_of(&["space:org.atgrp.members?collection=other".into()]).is_empty());
        assert!(actions_of(&["rpc:other.method".into()]).is_empty());
        assert!(actions_of(&["space:org.atgrp.invites?collection=x".into()]).is_empty());
        let g = Grant::with("r", &["admit"], &["member"], &["app.bsky.feed.post"]);
        assert_eq!(g.scopes.len(), 2);
        assert!(assigns(&BTreeSet::from(["*".to_string()]), "x"));
    }
}
