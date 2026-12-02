//! Member listing, lookup, assignment, removal, and leaving.

use super::invariants::{
    actor_roles, ensure_assignable, ensure_may_grant, ensure_not_last_configurer,
};
use super::{authorize, commit, extract_actor_did, member_view, page_limit, MEMBERS_SPACE};
use crate::error::{GroupHostError, Result};
use crate::moderation::revocation::{revoke_member, Revocation};
use crate::policy::{is_configurer, GroupAction};
use crate::state::AppState;
use crate::store::membership::{MemberEntry, JOIN_APPROVED};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::common::{
    ActorView, EmptyOutput, GroupInput, GroupViewBasic, MemberView,
};
use rsky_lexicon::org::atgrp::membership::{
    GetActorGroupsParams, GetActorParams, GroupMemberInput, ListMembersOutput, ListMembersParams,
    PutMemberInput, SearchActorsOutput, SearchActorsParams,
};

const SEARCH_DEFAULT_LIMIT: usize = 6;
const SEARCH_MAX_LIMIT: usize = 25;

pub async fn list_members(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<ListMembersParams>,
) -> Result<Json<ListMembersOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ReadGroup).await?;
    let page = state
        .membership_store
        .list_member_entries(
            &p.group,
            p.q.as_deref(),
            p.cursor.as_deref(),
            page_limit(p.limit),
        )
        .await?;
    Ok(Json(ListMembersOutput {
        cursor: page.cursor,
        members: page.items.into_iter().map(member_view).collect(),
    }))
}

pub async fn get_actor_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GetActorGroupsParams>,
) -> Result<Json<rsky_lexicon::org::atgrp::membership::GetActorGroupsOutput>> {
    extract_actor_did(&headers)?;
    let limit = page_limit(p.limit);
    let after = p.cursor.unwrap_or_default();
    let mut groups = Vec::new();
    for did in state.membership_store.actor_groups(&p.actor).await? {
        if did <= after {
            continue;
        }
        if let Some(g) = state.lifecycle_store.get_group(&did).await? {
            groups.push(GroupViewBasic {
                did: g.did,
                handle: g.handle,
            });
        }
        if groups.len() > limit {
            break;
        }
    }
    let page = crate::store::membership::paginate(groups, limit, |g| g.did.clone());
    Ok(Json(
        rsky_lexicon::org::atgrp::membership::GetActorGroupsOutput {
            cursor: page.cursor,
            groups: page.items,
        },
    ))
}

pub async fn get_actor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GetActorParams>,
) -> Result<Json<ActorView>> {
    extract_actor_did(&headers)?;
    let found = state
        .membership_store
        .find_actor(&p.actor)
        .await?
        .ok_or_else(|| GroupHostError::NotFound(format!("actor not found: {}", p.actor)))?;
    Ok(Json(ActorView {
        did: found.did,
        handle: found.handle,
        display_name: found.display_name,
    }))
}

pub async fn search_actors(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<SearchActorsParams>,
) -> Result<Json<SearchActorsOutput>> {
    extract_actor_did(&headers)?;
    let limit = p
        .limit
        .unwrap_or(SEARCH_DEFAULT_LIMIT)
        .clamp(1, SEARCH_MAX_LIMIT);
    let actors = state
        .membership_store
        .search_actors(&p.q, limit)
        .await?
        .into_iter()
        .map(|a| ActorView {
            did: a.did,
            handle: a.handle,
            display_name: a.display_name,
        })
        .collect();
    Ok(Json(SearchActorsOutput { actors }))
}

/// Sets a member's roles, admitting them if they were not one. The caller
/// must be able to grant each role added and revoke each role removed.
pub async fn put_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<PutMemberInput>,
) -> Result<Json<MemberView>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageMembers).await?;
    if state.policy.is_banned(group, &input.member).await? {
        return Err(GroupHostError::Banned(input.member));
    }
    let steward = actor_roles(&state, group, &actor).await?;
    let current = state
        .membership_store
        .get_member(group, &input.member)
        .await?;
    let old_ids = current
        .as_ref()
        .map(|m| m.roles.clone())
        .unwrap_or_default();

    let mut new_roles = Vec::with_capacity(input.roles.len());
    for id in &input.roles {
        let role = state
            .membership_store
            .get_role(group, id)
            .await?
            .ok_or_else(|| GroupHostError::BadRequest(format!("unknown role: {id}")))?;
        if !old_ids.contains(id) {
            ensure_may_grant(&steward, &role)?;
        }
        new_roles.push(role);
    }
    for id in old_ids.iter().filter(|id| !input.roles.contains(id)) {
        if let Some(role) = state.membership_store.get_role(group, id).await? {
            ensure_assignable(&steward, &role)?;
        }
    }
    if !is_configurer(&new_roles) {
        ensure_not_last_configurer(&state, group, &input.member).await?;
    }

    let joined_at = current.map_or_else(rsky_common::now, |m| m.joined_at);
    state
        .membership_store
        .put_member(crate::store::membership::Member {
            group_did: group.to_string(),
            actor_did: input.member.clone(),
            roles: input.roles.clone(),
            joined_at,
        })
        .await?;
    if input.handle.is_some() || input.display_name.is_some() {
        state
            .membership_store
            .set_member_profile(group, &input.member, input.handle, input.display_name)
            .await?;
    }
    state
        .membership_store
        .resolve_join_request(group, &input.member, JOIN_APPROVED, &actor)
        .await?;
    commit(&state, group, MEMBERS_SPACE).await?;
    Ok(Json(member_view(
        entry(&state, group, &input.member).await?,
    )))
}

/// The member as listed, with their profile.
pub(crate) async fn entry(
    state: &AppState,
    group_did: &str,
    member_did: &str,
) -> Result<MemberEntry> {
    state
        .membership_store
        .get_member_entry(group_did, member_did)
        .await?
        .ok_or_else(|| GroupHostError::NotMember(member_did.to_string()))
}

/// Removes a member against their will; the caller must be able to revoke
/// each of their roles.
pub async fn remove_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<GroupMemberInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageMembers).await?;
    let target = state
        .membership_store
        .get_member(group, &input.member)
        .await?
        .ok_or_else(|| GroupHostError::NotMember(input.member.clone()))?;
    let steward = actor_roles(&state, group, &actor).await?;
    for id in &target.roles {
        if let Some(role) = state.membership_store.get_role(group, id).await? {
            ensure_assignable(&steward, &role)?;
        }
    }
    revoke_member(&state, group, &input.member, &actor, Revocation::Remove).await?;
    Ok(Json(EmptyOutput {}))
}

pub async fn leave_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<GroupInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    super::ensure_active_group(&state, &input.group).await?;
    if state
        .membership_store
        .get_member(&input.group, &actor)
        .await?
        .is_none()
    {
        return Err(GroupHostError::NotMember(actor));
    }
    revoke_member(&state, &input.group, &actor, &actor, Revocation::Leave).await?;
    Ok(Json(EmptyOutput {}))
}

#[cfg(test)]
mod tests {
    use crate::error::GroupHostError;
    use crate::members::test_support::{Fixture, HookCall, G};
    use crate::store::membership::{Role, ADMIN_ROLE, MEMBER_ROLE, MODERATOR_ROLE};
    use axum::http::StatusCode;
    use serde_json::json;

    const ADMIN: &str = "did:plc:admin";
    const ADMIN2: &str = "did:plc:admin2";
    const MODERATOR: &str = "did:plc:mod";
    const MEMBER: &str = "did:plc:member";

    async fn fixture() -> Fixture {
        let f = Fixture::new().await;
        f.member(ADMIN, &[ADMIN_ROLE, MEMBER_ROLE]).await;
        f.member(MODERATOR, &[MODERATOR_ROLE]).await;
        f.member(MEMBER, &[MEMBER_ROLE]).await;
        f
    }

    #[tokio::test]
    async fn list_members_pages_and_searches() {
        let f = fixture().await;
        for i in 0..4 {
            f.member(&format!("did:plc:z{i}"), &[MEMBER_ROLE]).await;
        }
        f.stores
            .membership
            .set_member_profile(G, "did:plc:z2", Some("zed.test".into()), Some("Zed".into()))
            .await
            .unwrap();
        let (status, body) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listMembers?group={G}&limit=3"),
                MEMBER,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["members"].as_array().unwrap().len(), 3);
        let cursor = body["cursor"].as_str().unwrap().to_string();
        let (_, rest) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listMembers?group={G}&cursor={cursor}"),
                MEMBER,
            )
            .await;
        assert_eq!(rest["members"].as_array().unwrap().len(), 4);
        assert!(rest.get("cursor").is_none());

        let (_, found) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listMembers?group={G}&q=zed"),
                MEMBER,
            )
            .await;
        assert_eq!(
            found["members"],
            json!([{
                "actor": {"did": "did:plc:z2", "handle": "zed.test", "displayName": "Zed"},
                "roles": [{"role": "member"}],
                "joinedAt": found["members"][0]["joinedAt"]
            }])
        );

        let (status, _) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listMembers?group={G}"),
                "did:plc:stranger",
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, body) = f
            .call(
                "GET",
                &format!("/xrpc/org.atgrp.internal.listMembers?group={G}"),
                None,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    #[tokio::test]
    async fn actor_groups_lookup_and_search() {
        let f = fixture().await;
        f.lifecycle.add("did:plc:other", "other.groups.test");
        f.lifecycle.add("did:plc:third", "third.groups.test");
        for g in ["did:plc:other", "did:plc:third", "did:plc:gone"] {
            f.stores
                .membership
                .put_member(crate::store::membership::Member {
                    group_did: g.into(),
                    actor_did: MEMBER.into(),
                    roles: vec![MEMBER_ROLE.into()],
                    joined_at: rsky_common::now(),
                })
                .await
                .unwrap();
        }
        f.stores
            .membership
            .set_member_profile(G, MEMBER, Some("member.test".into()), None)
            .await
            .unwrap();

        let uri = format!("/xrpc/org.atgrp.internal.getActorGroups?actor={MEMBER}&limit=2");
        let (status, body) = f.get(&uri, ADMIN).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["groups"],
            json!([{"did": G, "handle": "group.groups.test"},
                   {"did": "did:plc:other", "handle": "other.groups.test"}])
        );
        let (_, rest) = f
            .get(
                &format!("{uri}&cursor={}", body["cursor"].as_str().unwrap()),
                ADMIN,
            )
            .await;
        assert_eq!(
            rest["groups"],
            json!([{"did": "did:plc:third", "handle": "third.groups.test"}])
        );

        let (_, actor) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.getActor?actor={MEMBER}"),
                ADMIN,
            )
            .await;
        assert_eq!(actor, json!({"did": MEMBER, "handle": "member.test"}));
        let (status, _) = f
            .get(
                "/xrpc/org.atgrp.internal.getActor?actor=did:plc:nobody",
                ADMIN,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, found) = f
            .get(
                "/xrpc/org.atgrp.internal.searchActors?q=member&limit=99",
                ADMIN,
            )
            .await;
        assert_eq!(
            found["actors"],
            json!([{"did": MEMBER, "handle": "member.test"}])
        );
    }

    #[tokio::test]
    async fn put_member_assigns_and_syncs() {
        let f = fixture().await;
        let (status, body) = f
            .post(
                "org.atgrp.internal.putMember",
                ADMIN,
                json!({"group": G, "member": "did:plc:new", "roles": [MODERATOR_ROLE],
                       "handle": "new.test"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["actor"],
            json!({"did": "did:plc:new", "handle": "new.test"})
        );
        assert_eq!(body["roles"], json!([{"role": "moderator"}]));
        assert!(
            matches!(&f.hook.calls()[..], [HookCall::Commit(g, s, _)] if g == G && s == "members")
        );

        let (status, body) = f
            .post(
                "org.atgrp.internal.putMember",
                ADMIN,
                json!({"group": G, "member": "did:plc:new", "roles": ["ghost"]}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    #[tokio::test]
    async fn put_member_enforces_assignable_and_scopes() {
        let f = fixture().await;
        f.stores
            .membership
            .save_role(Role {
                group_did: G.into(),
                id: "poster".into(),
                name: "Poster".into(),
                permissions: vec![],
                scopes: vec!["repo:*".into()],
                assignable: true,
                is_configurer: false,
                created_at: rsky_common::now(),
            })
            .await
            .unwrap();
        let put = |roles: serde_json::Value| json!({"group": G, "member": MEMBER, "roles": roles});
        let (status, body) = f
            .post(
                "org.atgrp.internal.putMember",
                MODERATOR,
                put(json!([ADMIN_ROLE])),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("Forbidden"))
        );
        let (status, body) = f
            .post(
                "org.atgrp.internal.putMember",
                MODERATOR,
                put(json!(["poster"])),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("ScopeMissing"))
        );
        let (status, _) = f
            .post(
                "org.atgrp.internal.putMember",
                MODERATOR,
                put(json!([MEMBER_ROLE, MODERATOR_ROLE])),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = f
            .post(
                "org.atgrp.internal.putMember",
                MODERATOR,
                json!({"group": G, "member": ADMIN, "roles": [MEMBER_ROLE]}),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("Forbidden"))
        );
        let (status, _) = f
            .post(
                "org.atgrp.internal.putMember",
                "did:plc:stranger",
                put(json!([MEMBER_ROLE])),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn last_configurer_cannot_be_demoted_removed_or_leave() {
        let f = fixture().await;
        let demote = |who: &str| json!({"group": G, "member": who, "roles": [MEMBER_ROLE]});
        let (status, body) = f
            .post("org.atgrp.internal.putMember", ADMIN, demote(ADMIN))
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("LastConfigurer"))
        );
        let (_, body) = f
            .post("org.atgrp.leaveGroup", ADMIN, json!({"group": G}))
            .await;
        assert_eq!(body["error"], "LastConfigurer");
        let (_, body) = f
            .post(
                "org.atgrp.internal.removeMember",
                ADMIN,
                json!({"group": G, "member": ADMIN}),
            )
            .await;
        assert_eq!(body["error"], "LastConfigurer");

        f.member(ADMIN2, &[ADMIN_ROLE]).await;
        let (status, _) = f
            .post("org.atgrp.internal.putMember", ADMIN, demote(ADMIN2))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = f
            .post("org.atgrp.internal.putMember", ADMIN, demote(ADMIN))
            .await;
        assert_eq!(body["error"], "LastConfigurer");

        f.member(ADMIN2, &[ADMIN_ROLE]).await;
        let (status, body) = f
            .post(
                "org.atgrp.internal.removeMember",
                ADMIN,
                json!({"group": G, "member": ADMIN2}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(f.auth.revoked(), vec![(G.to_string(), ADMIN2.to_string())]);
        let (_, body) = f
            .post(
                "org.atgrp.internal.removeMember",
                ADMIN,
                json!({"group": G, "member": ADMIN2}),
            )
            .await;
        assert_eq!(body["error"], "NotMember");
    }

    #[tokio::test]
    async fn moderator_cannot_remove_admin_but_member_can_leave() {
        let f = fixture().await;
        let (status, _) = f
            .post(
                "org.atgrp.internal.removeMember",
                MODERATOR,
                json!({"group": G, "member": ADMIN}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, body) = f
            .post("org.atgrp.group.leaveGroup", MEMBER, json!({"group": G}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(f
            .stores
            .membership
            .get_member(G, MEMBER)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            f.hook.calls()[0],
            HookCall::Revoked(G.into(), "*".into(), vec![MEMBER.into()])
        );
        let (_, body) = f
            .post("org.atgrp.leaveGroup", MEMBER, json!({"group": G}))
            .await;
        assert_eq!(body["error"], "NotMember");
    }

    #[tokio::test]
    async fn banned_accounts_cannot_be_put() {
        let f = fixture().await;
        crate::moderation::revocation::revoke_member(
            &f.state,
            G,
            MEMBER,
            ADMIN,
            crate::moderation::revocation::Revocation::Ban {
                reason: None,
                expires_at: None,
            },
        )
        .await
        .unwrap();
        let (_, body) = f
            .post(
                "org.atgrp.internal.putMember",
                ADMIN,
                json!({"group": G, "member": MEMBER, "roles": [MEMBER_ROLE]}),
            )
            .await;
        assert_eq!(body["error"], "Banned");
        assert!(matches!(
            super::entry(&f.state, G, MEMBER).await,
            Err(GroupHostError::NotMember(_))
        ));
    }
}
