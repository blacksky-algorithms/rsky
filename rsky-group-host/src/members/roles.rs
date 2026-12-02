//! Role definitions and declarative membership rules.

use super::invariants::{actor_roles, ensure_permissions_held, ensure_scopes_held};
use super::{authorize, commit, extract_actor_did, next_tid, rules, META_SPACE};
use crate::error::{GroupHostError, Result};
use crate::policy::{is_configurer, GroupAction};
use crate::state::AppState;
use crate::store::membership::{MembershipRuleEntry, Role};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::common::{EmptyOutput, GroupInput};
use rsky_lexicon::org::atgrp::membership::{
    DeleteMembershipRuleInput, DeleteRoleInput, ListMembershipRulesOutput, ListRolesOutput,
    MembershipRuleView, PutMembershipRuleInput, PutRoleInput, RoleView,
};

const MAX_ROLE_ID: usize = 64;

pub fn role_view(r: Role) -> RoleView {
    RoleView {
        id: r.id,
        name: r.name,
        permissions: r.permissions,
        scopes: r.scopes,
        assignable: r.assignable,
        is_configurer: r.is_configurer,
        created_at: Some(r.created_at).filter(|t| !t.is_empty()),
    }
}

fn rule_view(r: MembershipRuleEntry) -> MembershipRuleView {
    MembershipRuleView {
        id: r.id,
        rule: r.rule,
        created_at: r.created_at,
    }
}

fn configurers_only(what: &str) -> GroupHostError {
    GroupHostError::Forbidden(format!("only a configurer may change {what}"))
}

/// Creates or replaces a role. A steward who does not configure the group
/// may only define roles within the permissions and scopes they hold, and
/// may not touch a role that configures it.
pub async fn put_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<PutRoleInput>,
) -> Result<Json<RoleView>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageRoles).await?;
    let wanted = input.role;
    if wanted.id.is_empty() || wanted.id.len() > MAX_ROLE_ID {
        return Err(GroupHostError::BadRequest(format!(
            "role id must be 1 to {MAX_ROLE_ID} characters"
        )));
    }
    let steward = actor_roles(&state, group, &actor).await?;
    let existing = state.membership_store.get_role(group, &wanted.id).await?;
    if !is_configurer(&steward) {
        if wanted.is_configurer || existing.as_ref().is_some_and(|r| r.is_configurer) {
            return Err(configurers_only("a configuring role"));
        }
        ensure_permissions_held(&steward, &wanted.permissions)?;
    }
    ensure_scopes_held(&steward, &wanted.scopes)?;

    let role = Role {
        group_did: group.to_string(),
        id: wanted.id,
        name: wanted.name,
        permissions: wanted.permissions,
        scopes: wanted.scopes,
        assignable: wanted.assignable,
        is_configurer: wanted.is_configurer,
        created_at: existing
            .as_ref()
            .map(|r| r.created_at.clone())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(rsky_common::now),
    };
    let before = state.membership_store.count_configurers(group).await?;
    state.membership_store.save_role(role.clone()).await?;
    if before > 0 && state.membership_store.count_configurers(group).await? == 0 {
        match existing {
            Some(prev) if !prev.created_at.is_empty() => {
                state.membership_store.save_role(prev).await?
            }
            _ => {
                state.membership_store.delete_role(group, &role.id).await?;
            }
        }
        return Err(GroupHostError::LastConfigurer);
    }
    commit(&state, group, META_SPACE).await?;
    tracing::info!(group, role = %role.id, by = %actor, "role saved");
    Ok(Json(role_view(role)))
}

/// Deletes a stored role no member holds.
pub async fn delete_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DeleteRoleInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageRoles).await?;
    let role = state
        .membership_store
        .get_role(group, &input.id)
        .await?
        .ok_or_else(|| GroupHostError::NotFound(format!("no role {}", input.id)))?;
    if role.is_configurer && !is_configurer(&actor_roles(&state, group, &actor).await?) {
        return Err(configurers_only("a configuring role"));
    }
    if state
        .membership_store
        .count_members_with_role(group, &input.id)
        .await?
        > 0
    {
        return Err(GroupHostError::Conflict(format!(
            "role {} is still held",
            input.id
        )));
    }
    if !state.membership_store.delete_role(group, &input.id).await? {
        return Err(GroupHostError::NotFound(format!(
            "role {} is built in",
            input.id
        )));
    }
    commit(&state, group, META_SPACE).await?;
    Ok(Json(EmptyOutput {}))
}

pub async fn list_roles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GroupInput>,
) -> Result<Json<ListRolesOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ReadGroup).await?;
    let roles = state.membership_store.list_role_details(&p.group).await?;
    Ok(Json(ListRolesOutput {
        roles: roles.into_iter().map(role_view).collect(),
    }))
}

pub async fn put_membership_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<PutMembershipRuleInput>,
) -> Result<Json<MembershipRuleView>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageSettings).await?;
    rules::validate(&input.rule, group)?;
    let entry = MembershipRuleEntry {
        group_did: group.to_string(),
        id: input.id.unwrap_or_else(next_tid),
        rule: input.rule,
        created_at: rsky_common::now(),
    };
    state
        .membership_store
        .put_membership_rule(entry.clone())
        .await?;
    commit(&state, group, META_SPACE).await?;
    Ok(Json(rule_view(entry)))
}

pub async fn delete_membership_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DeleteMembershipRuleInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &input.group, &actor, GroupAction::ManageSettings).await?;
    if !state
        .membership_store
        .delete_membership_rule(&input.group, &input.id)
        .await?
    {
        return Err(GroupHostError::NotFound(format!("no rule {}", input.id)));
    }
    commit(&state, &input.group, META_SPACE).await?;
    Ok(Json(EmptyOutput {}))
}

pub async fn list_membership_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GroupInput>,
) -> Result<Json<ListMembershipRulesOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ReadGroup).await?;
    let rules = state
        .membership_store
        .list_membership_rules(&p.group)
        .await?;
    Ok(Json(ListMembershipRulesOutput {
        rules: rules.into_iter().map(rule_view).collect(),
    }))
}

#[cfg(test)]
mod tests {
    use crate::members::test_support::{Fixture, HookCall, G};
    use crate::policy::permissions;
    use crate::store::membership::{Role, ADMIN_ROLE, MEMBER_ROLE};
    use axum::http::StatusCode;
    use serde_json::json;

    const ADMIN: &str = "did:plc:admin";
    const STEWARD: &str = "did:plc:steward";
    const MEMBER: &str = "did:plc:member";

    async fn fixture() -> Fixture {
        let f = Fixture::new().await;
        f.member(ADMIN, &[ADMIN_ROLE]).await;
        f.member(MEMBER, &[MEMBER_ROLE]).await;
        f.member(STEWARD, &["steward"]).await;
        f.stores
            .membership
            .save_role(Role {
                group_did: G.into(),
                id: "steward".into(),
                name: "Steward".into(),
                permissions: vec![permissions::ROLES.into(), permissions::READ.into()],
                scopes: vec!["repo:app.bsky.*".into()],
                assignable: false,
                is_configurer: false,
                created_at: rsky_common::now(),
            })
            .await
            .unwrap();
        f
    }

    fn role(id: &str, perms: &[&str], scopes: &[&str], configurer: bool) -> serde_json::Value {
        json!({"group": G, "role": {"id": id, "name": id, "permissions": perms,
               "scopes": scopes, "assignable": true, "isConfigurer": configurer}})
    }

    #[tokio::test]
    async fn stewards_define_roles_within_what_they_hold() {
        let f = fixture().await;
        let (status, body) = f
            .post(
                "org.atgrp.internal.putRole",
                STEWARD,
                role(
                    "poster",
                    &["group.read"],
                    &["repo:app.bsky.feed.post"],
                    false,
                ),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["scopes"], json!(["repo:app.bsky.feed.post"]));
        assert!(body["createdAt"].is_string());
        assert!(matches!(&f.hook.calls()[..], [HookCall::Commit(_, s, _)] if s == "meta"));

        let (status, body) = f
            .post(
                "org.atgrp.internal.putRole",
                STEWARD,
                role("wide", &[], &["repo:*"], false),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("ScopeMissing"))
        );
        let (status, body) = f
            .post(
                "org.atgrp.internal.putRole",
                STEWARD,
                role("mods", &["mod.manage"], &[], false),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("Forbidden"))
        );
        let (status, _) = f
            .post(
                "org.atgrp.internal.putRole",
                STEWARD,
                role("boss", &[], &[], true),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = f
            .post(
                "org.atgrp.internal.putRole",
                STEWARD,
                role(ADMIN_ROLE, &[], &[], false),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = f
            .post(
                "org.atgrp.internal.putRole",
                MEMBER,
                role("x", &[], &[], false),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = f
            .post(
                "org.atgrp.internal.putRole",
                ADMIN,
                role("wide", &["*"], &["repo:*"], false),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = f
            .post(
                "org.atgrp.internal.putRole",
                ADMIN,
                role("", &[], &[], false),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (_, listed) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listRoles?group={G}"),
                MEMBER,
            )
            .await;
        let ids: Vec<_> = listed["roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            ["poster", "steward", "wide", "admin", "moderator", "member"]
        );
    }

    #[tokio::test]
    async fn removing_the_last_configuring_role_is_refused() {
        let f = fixture().await;
        let (status, body) = f
            .post(
                "org.atgrp.internal.putRole",
                ADMIN,
                role(ADMIN_ROLE, &[], &[], false),
            )
            .await;
        assert_eq!(body["error"], "LastConfigurer", "{status} {body}");
        let stored = f
            .stores
            .membership
            .get_role(G, ADMIN_ROLE)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.is_configurer);

        f.post(
            "org.atgrp.internal.putRole",
            ADMIN,
            role("owner", &[], &[], true),
        )
        .await;
        f.member("did:plc:owner", &["owner"]).await;
        f.post(
            "org.atgrp.internal.putRole",
            ADMIN,
            role(ADMIN_ROLE, &[], &[], true),
        )
        .await;
        let (_, body) = f
            .post(
                "org.atgrp.internal.putRole",
                ADMIN,
                role("owner", &[], &[], false),
            )
            .await;
        assert_eq!(body["isConfigurer"], false, "{body}");
        let (_, body) = f
            .post(
                "org.atgrp.internal.putRole",
                ADMIN,
                role(ADMIN_ROLE, &[], &[], false),
            )
            .await;
        assert_eq!(body["error"], "LastConfigurer");
        assert!(
            f.stores
                .membership
                .get_role(G, ADMIN_ROLE)
                .await
                .unwrap()
                .unwrap()
                .is_configurer
        );
    }

    #[tokio::test]
    async fn deleting_roles() {
        let f = fixture().await;
        let del = |id: &str| json!({"group": G, "id": id});
        let (status, _) = f
            .post("org.atgrp.internal.deleteRole", ADMIN, del("steward"))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = f
            .post("org.atgrp.internal.deleteRole", ADMIN, del("ghost"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = f
            .post("org.atgrp.internal.deleteRole", ADMIN, del("moderator"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = f
            .post("org.atgrp.internal.deleteRole", STEWARD, del(ADMIN_ROLE))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        f.post(
            "org.atgrp.internal.putRole",
            ADMIN,
            role("temp", &[], &[], false),
        )
        .await;
        let (status, _) = f
            .post("org.atgrp.internal.deleteRole", STEWARD, del("temp"))
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn membership_rule_endpoints() {
        let f = fixture().await;
        let rule = json!({"type": "all_of", "rules": [{"type": "account_age", "minDays": 30}]});
        let (status, body) = f
            .post(
                "org.atgrp.internal.putMembershipRule",
                ADMIN,
                json!({"group": G, "rule": rule}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id = body["id"].as_str().unwrap().to_string();
        assert_eq!(body["rule"], rule);

        let deep = json!({"type": "not", "rule": {"type": "not", "rule": {"type": "not", "rule":
                    {"type": "not", "rule": {"type": "account_age", "minDays": 1}}}}});
        let (status, _) = f
            .post(
                "org.atgrp.internal.putMembershipRule",
                ADMIN,
                json!({"group": G, "rule": deep}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = f
            .post(
                "org.atgrp.internal.putMembershipRule",
                STEWARD,
                json!({"group": G, "rule": rule}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (_, listed) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listMembershipRules?group={G}"),
                MEMBER,
            )
            .await;
        assert_eq!(listed["rules"][0]["id"], id.as_str());
        let del = json!({"group": G, "id": id});
        let (status, _) = f
            .post(
                "org.atgrp.internal.deleteMembershipRule",
                ADMIN,
                del.clone(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = f
            .post("org.atgrp.internal.deleteMembershipRule", ADMIN, del)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(f.hook.calls().len(), 2);
    }
}
