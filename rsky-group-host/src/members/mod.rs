//! Membership, roles, invites, join requests, and membership rules.

pub mod handlers;
pub mod invariants;
pub mod invites;
pub mod join;
pub mod roles;
pub mod rules;
#[cfg(test)]
pub(crate) mod test_support;

use crate::error::{GroupHostError, Result};
use crate::policy::GroupAction;
use crate::state::AppState;
use crate::store::lifecycle::GroupStatus;
use crate::store::membership::MemberEntry;
use axum::http::header::AUTHORIZATION;
use axum::http::HeaderMap;
use axum::routing::{get, post, MethodRouter};
use axum::Router;
use rsky_common::tid::Ticker;
use rsky_lexicon::org::atgrp::common::{ActorView, MemberView, RoleRef};
use std::sync::{LazyLock, Mutex};

/// The control-plane space holding members and roles.
pub const MEMBERS_SPACE: &str = "members";
/// The control-plane space holding the group's configuration.
pub const META_SPACE: &str = "meta";

pub const DEFAULT_LIMIT: usize = 50;
pub const MAX_LIMIT: usize = 100;

pub fn routes() -> Router<AppState> {
    let routes: [(&str, &str, MethodRouter<AppState>); 24] = [
        (
            "org.atgrp.requestJoin",
            "org.atgrp.group.requestJoin",
            post(join::request_join),
        ),
        (
            "org.atgrp.cancelJoinRequest",
            "org.atgrp.group.cancelJoinRequest",
            post(join::cancel_join_request),
        ),
        (
            "org.atgrp.denyJoinRequest",
            "org.atgrp.group.denyJoinRequest",
            post(join::deny_join_request),
        ),
        (
            "org.atgrp.approveJoinRequest",
            "org.atgrp.group.approveJoinRequest",
            post(join::approve_join_request),
        ),
        (
            "org.atgrp.listJoinRequests",
            "org.atgrp.group.listJoinRequests",
            get(join::list_join_requests),
        ),
        (
            "org.atgrp.leaveGroup",
            "org.atgrp.group.leaveGroup",
            post(handlers::leave_group),
        ),
        (
            "org.atgrp.internal.getJoinRequest",
            "",
            get(join::get_join_request),
        ),
        (
            "org.atgrp.internal.listMembers",
            "",
            get(handlers::list_members),
        ),
        (
            "org.atgrp.internal.getActorGroups",
            "",
            get(handlers::get_actor_groups),
        ),
        ("org.atgrp.internal.getActor", "", get(handlers::get_actor)),
        (
            "org.atgrp.internal.searchActors",
            "",
            get(handlers::search_actors),
        ),
        (
            "org.atgrp.internal.putMember",
            "",
            post(handlers::put_member),
        ),
        (
            "org.atgrp.internal.removeMember",
            "",
            post(handlers::remove_member),
        ),
        (
            "org.atgrp.internal.createInvite",
            "",
            post(invites::create_invite),
        ),
        (
            "org.atgrp.internal.redeemInvite",
            "",
            post(invites::redeem_invite),
        ),
        (
            "org.atgrp.internal.declineInvite",
            "",
            post(invites::decline_invite),
        ),
        (
            "org.atgrp.internal.listInvites",
            "",
            get(invites::list_invites),
        ),
        (
            "org.atgrp.internal.getActorInvites",
            "",
            get(invites::get_actor_invites),
        ),
        ("org.atgrp.internal.putRole", "", post(roles::put_role)),
        (
            "org.atgrp.internal.deleteRole",
            "",
            post(roles::delete_role),
        ),
        ("org.atgrp.internal.listRoles", "", get(roles::list_roles)),
        (
            "org.atgrp.internal.putMembershipRule",
            "",
            post(roles::put_membership_rule),
        ),
        (
            "org.atgrp.internal.deleteMembershipRule",
            "",
            post(roles::delete_membership_rule),
        ),
        (
            "org.atgrp.internal.listMembershipRules",
            "",
            get(roles::list_membership_rules),
        ),
    ];
    mount(routes)
}

/// Serves each method at its NSID and, where one is given, an alias.
pub(crate) fn mount<const N: usize>(
    routes: [(&str, &str, MethodRouter<AppState>); N],
) -> Router<AppState> {
    routes
        .into_iter()
        .fold(Router::new(), |router, (nsid, alias, method)| {
            let router = router.route(&format!("/xrpc/{nsid}"), method.clone());
            match alias {
                "" => router,
                alias => router.route(&format!("/xrpc/{alias}"), method),
            }
        })
}

/// The DID of the account making the request. Every handler resolves its
/// caller here and nowhere else.
pub fn extract_actor_did(headers: &HeaderMap) -> Result<String> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| GroupHostError::Unauthorized("bearer token required".into()))?;
    verify_bearer(token)
}

#[cfg(test)]
fn verify_bearer(token: &str) -> Result<String> {
    match token.starts_with("did:") {
        true => Ok(token.to_string()),
        false => Err(GroupHostError::Unauthorized("invalid token".into())),
    }
}

#[cfg(not(test))]
fn verify_bearer(_token: &str) -> Result<String> {
    Err(GroupHostError::Unauthorized(
        "token verification is not configured".into(),
    ))
}

static TICKER: LazyLock<Mutex<Ticker>> = LazyLock::new(|| Mutex::new(Ticker::new()));

/// A fresh TID, later than every one this process has handed out.
pub fn next_tid() -> String {
    let mut ticker = TICKER.lock().unwrap_or_else(|e| e.into_inner());
    ticker.next(None).to_string()
}

pub fn page_limit(limit: Option<usize>) -> usize {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

/// Fails unless the group exists and is active.
pub async fn ensure_active_group(state: &AppState, group_did: &str) -> Result<()> {
    let group = state
        .lifecycle_store
        .get_group(group_did)
        .await?
        .ok_or_else(|| GroupHostError::GroupNotFound(group_did.to_string()))?;
    match group.status {
        GroupStatus::Active => Ok(()),
        _ => Err(GroupHostError::GroupDeactivated(group_did.to_string())),
    }
}

/// Fails with `Forbidden` unless the policy allows `actor_did` to `action`.
pub async fn authorize(
    state: &AppState,
    group_did: &str,
    actor_did: &str,
    action: GroupAction,
) -> Result<()> {
    let decision = state
        .policy
        .can_perform_action(group_did, actor_did, &action)
        .await?;
    match decision {
        crate::policy::PolicyDecision::Allow => Ok(()),
        crate::policy::PolicyDecision::Deny { reason } => Err(GroupHostError::Forbidden(reason)),
    }
}

/// Announces a change to one of the group's control-plane spaces under a
/// fresh revision, and returns that revision.
pub async fn commit(state: &AppState, group_did: &str, space: &str) -> Result<String> {
    let rev = next_tid();
    state
        .sync_hook
        .on_space_commit(group_did, space, &rev)
        .await?;
    Ok(rev)
}

pub fn member_view(entry: MemberEntry) -> MemberView {
    MemberView {
        actor: ActorView {
            did: entry.member.actor_did,
            handle: entry.handle,
            display_name: entry.display_name,
        },
        roles: entry
            .member
            .roles
            .into_iter()
            .map(|role| RoleRef { role })
            .collect(),
        joined_at: Some(entry.member.joined_at),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn actor_comes_from_the_bearer_token() {
        let mut headers = HeaderMap::new();
        assert!(matches!(
            extract_actor_did(&headers),
            Err(GroupHostError::Unauthorized(_))
        ));
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer nope"));
        assert!(extract_actor_did(&headers).is_err());
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer did:plc:a"));
        assert_eq!(extract_actor_did(&headers).unwrap(), "did:plc:a");
    }

    #[test]
    fn tids_increase_and_limits_clamp() {
        let a = next_tid();
        let b = next_tid();
        assert!(b > a, "{a} {b}");
        assert_eq!(page_limit(None), DEFAULT_LIMIT);
        assert_eq!(page_limit(Some(0)), 1);
        assert_eq!(page_limit(Some(1000)), MAX_LIMIT);
    }
}
