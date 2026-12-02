//! Listing members, looking people up, and leaving. A group's members are
//! its members' alone to know: lookups show only the caller and those who
//! share a group with them.

use super::{actor_view, member_roles, member_view, page_limit, ApiError, ApiResult};
use crate::auth::Xrpc;
use crate::moderation::revocation::leave;
use crate::state::AppState;
use crate::store::lifecycle::GroupStatus;
use crate::store::membership::paginate;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::common::{ActorView, EmptyOutput, GroupInput, GroupViewBasic};
use rsky_lexicon::org::atgrp::membership::{
    GetActorGroupsOutput, GetActorGroupsParams, GetActorParams, ListMembersOutput,
    ListMembersParams, SearchActor, SearchActorsOutput, SearchActorsParams,
};

const SEARCH_DEFAULT_LIMIT: usize = 6;
const SEARCH_MAX_LIMIT: usize = 25;

fn actor_not_found(actor: &str) -> ApiError {
    ApiError::bad("ActorNotFound", format!("no one here by {actor}"))
}

pub async fn list_members(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<ListMembersParams>,
) -> ApiResult<Json<ListMembersOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    member_roles(&state, &p.group, &me).await?;
    let page = state
        .membership_store
        .list_member_entries(
            &p.group,
            p.q.as_deref(),
            p.cursor.as_deref(),
            page_limit(p.limit),
        )
        .await?;
    let mut members = Vec::with_capacity(page.items.len());
    for mut entry in page.items {
        if entry.handle.is_none() && state.config.plc_url != crate::lifecycle::plc::LOCAL_PLC {
            if let Ok(doc) =
                crate::lifecycle::plc::resolve(&state, &entry.member.actor_did, None).await
            {
                entry.handle = doc["alsoKnownAs"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.strip_prefix("at://"))
                    .map(String::from);
            }
        }
        members.push(member_view(entry));
    }
    Ok(Json(ListMembersOutput {
        cursor: page.cursor,
        members,
    }))
}

/// The groups someone is in: every one of the caller's own, and of anyone
/// else's only those the caller is in too.
pub async fn get_actor_groups(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GetActorGroupsParams>,
) -> ApiResult<Json<GetActorGroupsOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    let actor = p.actor.trim_start_matches('@').to_lowercase();
    if !actor.starts_with("did:") {
        return Err(actor_not_found(&p.actor));
    }
    let mine = state.membership_store.actor_groups(&me).await?;
    let after = p.cursor.unwrap_or_default();
    let shown: Vec<String> = state
        .membership_store
        .actor_groups(&actor)
        .await?
        .into_iter()
        .filter(|g| (actor == me || mine.contains(g)) && *g > after)
        .collect();
    let mut groups = Vec::new();
    for did in shown {
        let Some(group) = state.lifecycle_store.get_group(&did).await? else {
            continue;
        };
        if group.status != GroupStatus::Active {
            continue;
        }
        groups.push(GroupViewBasic {
            member_count: Some(state.membership_store.count_members(&did).await?),
            did: group.did,
            handle: group.handle,
            address: None,
            display_name: None,
            avatar: None,
            url: None,
            sample_members: None,
        });
    }
    let page = paginate(groups, page_limit(p.limit), |g| g.did.clone());
    Ok(Json(GetActorGroupsOutput {
        cursor: page.cursor,
        groups: page.items,
    }))
}

/// A person, for someone signed in: themselves, or anyone who shares a
/// group with them.
pub async fn get_actor(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GetActorParams>,
) -> ApiResult<Json<ActorView>> {
    let me = xrpc.member(&state, &headers).await?;
    if p.actor != me && !state.membership_store.share_a_group(&me, &p.actor).await? {
        return Err(actor_not_found(&p.actor));
    }
    let handle = state
        .membership_store
        .find_actor(&p.actor)
        .await?
        .and_then(|a| a.handle);
    Ok(Json(actor_view(p.actor, handle)))
}

/// People by handle among those the caller may see.
pub async fn search_actors(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<SearchActorsParams>,
) -> ApiResult<Json<SearchActorsOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    let q = p.q.trim().trim_start_matches('@').to_ascii_lowercase();
    let limit = p
        .limit
        .unwrap_or(SEARCH_DEFAULT_LIMIT)
        .clamp(1, SEARCH_MAX_LIMIT);
    if q.chars().count() < 2 {
        return Ok(Json(SearchActorsOutput { actors: Vec::new() }));
    }
    let actors = state
        .membership_store
        .search_visible_actors(&me, &q, limit)
        .await?
        .into_iter()
        .filter_map(|a| {
            Some(SearchActor {
                did: a.did,
                handle: a.handle?,
                display_name: a.display_name,
                avatar: None,
            })
        })
        .collect();
    Ok(Json(SearchActorsOutput { actors }))
}

pub async fn leave_group(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<GroupInput>,
) -> ApiResult<Json<EmptyOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    leave(&state, &input.group, &me).await?;
    Ok(Json(EmptyOutput {}))
}

#[cfg(test)]
mod tests {
    use crate::members::test_support::{Fixture, G};
    use crate::store::membership::{ADMIN_ROLE, MEMBER_ROLE};
    use axum::http::StatusCode;
    use serde_json::json;

    const ADMIN: &str = "did:plc:admin";
    const MEMBER: &str = "did:plc:member";
    const OUTSIDER: &str = "did:plc:outsider";
    const OTHER: &str = "did:plc:other";

    async fn fixture() -> Fixture {
        let f = Fixture::new().await;
        f.member(ADMIN, &[ADMIN_ROLE, MEMBER_ROLE]).await;
        f.member(MEMBER, &[MEMBER_ROLE]).await;
        f.add_group(OTHER, "other.test").await;
        f.member_of(OTHER, OUTSIDER, &[ADMIN_ROLE, MEMBER_ROLE])
            .await;
        f.member_of(OTHER, MEMBER, &[MEMBER_ROLE]).await;
        f.stores
            .membership
            .set_member_profile(G, MEMBER, Some("member.test".into()), None)
            .await
            .unwrap();
        f.stores
            .membership
            .set_member_profile(OTHER, OUTSIDER, Some("membrane.test".into()), None)
            .await
            .unwrap();
        f
    }

    #[tokio::test]
    async fn list_members_pages_and_searches() {
        let f = fixture().await;
        for i in 0..3 {
            f.member(&format!("did:plc:z{i}"), &[MEMBER_ROLE]).await;
        }
        let uri = format!("/xrpc/org.atgrp.internal.listMembers?group={G}&limit=2");
        let (status, body) = f.get(&uri, MEMBER).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["members"].as_array().unwrap().len(), 2);
        let (_, rest) = f
            .get(
                &format!(
                    "/xrpc/org.atgrp.internal.listMembers?group={G}&cursor={}",
                    body["cursor"].as_str().unwrap()
                ),
                MEMBER,
            )
            .await;
        assert_eq!(rest["members"].as_array().unwrap().len(), 3);
        let (_, found) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listMembers?group={G}&q=member.t"),
                MEMBER,
            )
            .await;
        assert_eq!(
            found["members"],
            json!([{"actor": {"did": MEMBER, "handle": "member.test"}, "roles": [{"role": "member"}]}])
        );
        let (status, _) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listMembers?group={G}"),
                OUTSIDER,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = f
            .call(
                "GET",
                &format!("/xrpc/org.atgrp.internal.listMembers?group={G}"),
                None,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn actor_groups_are_cross_tenant_isolated() {
        let f = fixture().await;
        let uri = |actor: &str| format!("/xrpc/org.atgrp.internal.getActorGroups?actor={actor}");
        let (_, own) = f.get(&uri(MEMBER), MEMBER).await;
        let dids: Vec<_> = own["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["did"].clone())
            .collect();
        assert_eq!(dids, [json!(G), json!(OTHER)]);
        assert_eq!(own["groups"][0]["memberCount"], 2);
        let (_, seen_by_admin) = f.get(&uri(MEMBER), ADMIN).await;
        assert_eq!(
            seen_by_admin["groups"],
            json!([{"did": G, "handle": "group.groups.test", "memberCount": 2}])
        );
        let (_, seen_by_outsider) = f.get(&uri(MEMBER), OUTSIDER).await;
        assert_eq!(seen_by_outsider["groups"][0]["did"], OTHER);
        assert_eq!(seen_by_outsider["groups"].as_array().unwrap().len(), 1);
        let (_, nothing) = f.get(&uri(OUTSIDER), ADMIN).await;
        assert_eq!(nothing["groups"], json!([]));
        let (_, page) = f.get(&format!("{}&limit=1", uri(MEMBER)), MEMBER).await;
        assert_eq!(page["cursor"], G);
        let (_, rest) = f.get(&format!("{}&cursor={G}", uri(MEMBER)), MEMBER).await;
        assert_eq!(rest["groups"][0]["did"], OTHER);
        let (_, body) = f.get(&uri("member.test"), MEMBER).await;
        assert_eq!(body["error"], "ActorNotFound");
    }

    #[tokio::test]
    async fn actor_lookup_and_search_are_scoped_to_shared_groups() {
        let f = fixture().await;
        let get = |actor: &str| format!("/xrpc/org.atgrp.internal.getActor?actor={actor}");
        let (_, me) = f.get(&get(ADMIN), ADMIN).await;
        assert_eq!(me, json!({"did": ADMIN}));
        let (_, shared) = f.get(&get(MEMBER), ADMIN).await;
        assert_eq!(shared, json!({"did": MEMBER, "handle": "member.test"}));
        let (status, body) = f.get(&get(OUTSIDER), ADMIN).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("ActorNotFound"))
        );
        let (_, seen) = f.get(&get(OUTSIDER), MEMBER).await;
        assert_eq!(seen["handle"], "membrane.test");

        let search = "/xrpc/org.atgrp.internal.searchActors?q=@MEM&limit=99";
        let (_, admin_sees) = f.get(search, ADMIN).await;
        assert_eq!(
            admin_sees,
            json!({"actors": [{"did": MEMBER, "handle": "member.test"}]})
        );
        let (_, member_sees) = f.get(search, MEMBER).await;
        assert_eq!(member_sees["actors"].as_array().unwrap().len(), 2);
        let (_, short) = f
            .get("/xrpc/org.atgrp.internal.searchActors?q=m", MEMBER)
            .await;
        assert_eq!(short, json!({"actors": []}));
        let (status, _) = f
            .call(
                "GET",
                "/xrpc/org.atgrp.internal.searchActors?q=mem",
                None,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn leaving_over_http() {
        let f = fixture().await;
        let (status, _) = f
            .post("org.atgrp.leaveGroup", MEMBER, json!({"group": G}))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = f
            .post("org.atgrp.leaveGroup", MEMBER, json!({"group": G}))
            .await;
        assert_eq!(body["error"], "NotAMember");
        let (_, body) = f
            .post("org.atgrp.leaveGroup", ADMIN, json!({"group": G}))
            .await;
        assert_eq!(body["error"], "LastConfigurer");
    }
}
