//! Joining a group: at once with an invite, or when the group's
//! declarative membership rules admit the asker; otherwise by a request
//! that someone holding `admit` decides on by writing the membership
//! ([`super::writes`]), or turns down with `denyJoinRequest`.

use super::invites::{invite_uri, waiting_invite};
use super::rules::{admits, ActorFacts};
use super::writes::admit;
use super::{ensure_active_group, page_limit, require, ApiError, ApiResult};
use crate::auth::Xrpc;
use crate::error::GroupHostError;
use crate::state::AppState;
use crate::store::membership::{JoinRequest, JOIN_CANCELLED, JOIN_DENIED};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::common::{EmptyOutput, GroupInput, GroupPageParams, StrongRef};
use rsky_lexicon::org::atgrp::membership::{
    GetJoinRequestOutput, GroupMemberInput, JoinRequestView, ListJoinRequestsOutput,
    RequestJoinInput, RequestJoinOutput, JOIN_ADMITTED, JOIN_PENDING,
};

pub fn request_view(r: JoinRequest) -> JoinRequestView {
    JoinRequestView {
        member: r.actor_did,
        created_at: r.created_at,
        message: r.message,
        actor: None,
    }
}

fn no_request() -> ApiError {
    ApiError::bad("JoinRequestNotFound", "no request from them is waiting")
}

fn admitted(membership: StrongRef) -> RequestJoinOutput {
    RequestJoinOutput {
        status: JOIN_ADMITTED.into(),
        request: None,
        membership: Some(membership),
    }
}

/// What the host knows of `did` without asking the network.
async fn local_facts(state: &AppState, did: &str) -> ApiResult<ActorFacts> {
    Ok(ActorFacts {
        did: did.into(),
        handle: state
            .membership_store
            .find_actor(did)
            .await?
            .and_then(|a| a.handle),
        groups: state.membership_store.actor_groups(did).await?,
        ..Default::default()
    })
}

pub async fn request_join(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<RequestJoinInput>,
) -> ApiResult<Json<RequestJoinOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    let group = input.group.as_str();
    ensure_active_group(&state, group).await?;
    if state.policy.is_banned(group, &me).await? {
        return Err(GroupHostError::Banned(me).into());
    }
    if state
        .membership_store
        .get_member(group, &me)
        .await?
        .is_some()
    {
        return Err(ApiError::bad("AlreadyMember", "you are a member already"));
    }
    let waiting = waiting_invite(&state, group, &me).await?;
    if let Some(named) = &input.invite {
        if waiting.as_ref().is_none_or(|w| invite_uri(w) != *named) {
            return Err(ApiError::bad(
                "InvalidInvite",
                "that invite is not one from this group to you, waiting",
            ));
        }
    }
    if waiting.is_some() {
        let membership = admit(&state, group, &me).await?;
        state.membership_store.delete_invite(group, &me).await?;
        return Ok(Json(admitted(membership)));
    }
    let rules: Vec<_> = state
        .membership_store
        .list_membership_rules(group)
        .await?
        .into_iter()
        .map(|r| r.rule)
        .collect();
    if admits(&rules, &local_facts(&state, &me).await?, chrono::Utc::now()) {
        return Ok(Json(admitted(admit(&state, group, &me).await?)));
    }
    let request = JoinRequest {
        group_did: group.into(),
        actor_did: me.clone(),
        message: input.message,
        created_at: rsky_common::now(),
    };
    state
        .membership_store
        .put_join_request(request.clone())
        .await?;
    tracing::info!(group, member = %me, "join request pending");
    Ok(Json(RequestJoinOutput {
        status: JOIN_PENDING.into(),
        request: Some(request_view(request)),
        membership: None,
    }))
}

pub async fn get_join_request(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GroupInput>,
) -> ApiResult<Json<GetJoinRequestOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    ensure_active_group(&state, &p.group).await?;
    let request = state
        .membership_store
        .get_join_request(&p.group, &me)
        .await?
        .map(request_view);
    Ok(Json(GetJoinRequestOutput { request }))
}

pub async fn list_join_requests(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GroupPageParams>,
) -> ApiResult<Json<ListJoinRequestsOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    require(&state, &p.group, &me, "admit").await?;
    let page = state
        .membership_store
        .list_join_requests(&p.group, p.cursor.as_deref(), page_limit(p.limit))
        .await
        .map_err(|_| ApiError::bad("InvalidCursor", "the cursor isn't one this host gave"))?;
    Ok(Json(ListJoinRequestsOutput {
        cursor: page.cursor,
        requests: page.items.into_iter().map(request_view).collect(),
    }))
}

pub async fn deny_join_request(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<GroupMemberInput>,
) -> ApiResult<Json<EmptyOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    require(&state, &input.group, &me, "admit").await?;
    if !state
        .membership_store
        .resolve_join_request(&input.group, &input.member, JOIN_DENIED, &me)
        .await?
    {
        return Err(no_request());
    }
    Ok(Json(EmptyOutput {}))
}

pub async fn cancel_join_request(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<GroupInput>,
) -> ApiResult<Json<EmptyOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    ensure_active_group(&state, &input.group).await?;
    if !state
        .membership_store
        .resolve_join_request(&input.group, &me, JOIN_CANCELLED, &me)
        .await?
    {
        return Err(no_request());
    }
    Ok(Json(EmptyOutput {}))
}

#[cfg(test)]
mod tests {
    use crate::members::rules::MembershipRule;
    use crate::members::test_support::{Fixture, HookCall, G};
    use crate::members::writes::{write_members, MemberWrite};
    use crate::store::membership::{MembershipRuleEntry, ADMIN_ROLE, MEMBER_ROLE};
    use axum::http::StatusCode;
    use serde_json::json;

    const ADMIN: &str = "did:plc:admin";
    const MODERATOR: &str = "did:plc:mod";
    const ALICE: &str = "did:plc:alice";
    const BOB: &str = "did:plc:bob";

    async fn fixture() -> Fixture {
        let f = Fixture::new().await;
        f.moderator_role().await;
        f.member(ADMIN, &[ADMIN_ROLE, MEMBER_ROLE]).await;
        f.member(MODERATOR, &["moderator", MEMBER_ROLE]).await;
        f
    }

    #[tokio::test]
    async fn request_list_admit_deny_cancel() {
        let f = fixture().await;
        let (status, body) = f
            .post(
                "org.atgrp.requestJoin",
                ALICE,
                json!({"group": G, "message": "hi"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({"status": "pending", "request": {
            "member": ALICE, "createdAt": body["request"]["createdAt"], "message": "hi"}})
        );
        f.post("org.atgrp.requestJoin", BOB, json!({"group": G}))
            .await;

        let (_, mine) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.getJoinRequest?group={G}"),
                ALICE,
            )
            .await;
        assert_eq!(mine["request"]["member"], ALICE);

        let list = format!("/xrpc/org.atgrp.listJoinRequests?group={G}&limit=1");
        let (status, _) = f.get(&list, ALICE).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, page) = f.get(&list, MODERATOR).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["requests"][0]["member"], BOB);
        let (_, rest) = f
            .get(
                &format!("{list}&cursor={}", page["cursor"].as_str().unwrap()),
                MODERATOR,
            )
            .await;
        assert_eq!(rest["requests"][0]["member"], ALICE);
        let (_, body) = f.get(&format!("{list}&cursor=nope"), MODERATOR).await;
        assert_eq!(body["error"], "InvalidCursor");

        let write = MemberWrite::PutMembership {
            member: ALICE.into(),
            roles: vec![MEMBER_ROLE.into()],
        };
        write_members(&f.state, G, MODERATOR, vec![write])
            .await
            .unwrap();
        assert!(matches!(&f.hook.calls()[..], [HookCall::Commit(_, s, _)] if s == "members"));
        let (_, mine) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.getJoinRequest?group={G}"),
                ALICE,
            )
            .await;
        assert_eq!(mine, json!({}));
        let (_, again) = f
            .post("org.atgrp.requestJoin", ALICE, json!({"group": G}))
            .await;
        assert_eq!(again["error"], "AlreadyMember");

        let deny = json!({"group": G, "member": BOB});
        let (status, _) = f
            .post("org.atgrp.denyJoinRequest", MODERATOR, deny.clone())
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = f.post("org.atgrp.denyJoinRequest", MODERATOR, deny).await;
        assert_eq!(body["error"], "JoinRequestNotFound");

        f.post("org.atgrp.requestJoin", BOB, json!({"group": G}))
            .await;
        let (status, _) = f
            .post("org.atgrp.cancelJoinRequest", BOB, json!({"group": G}))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = f
            .post("org.atgrp.cancelJoinRequest", BOB, json!({"group": G}))
            .await;
        assert_eq!(body["error"], "JoinRequestNotFound");
    }

    #[tokio::test]
    async fn banned_unknown_and_deactivated() {
        let f = fixture().await;
        crate::moderation::takedown::ban_member(&f.state, G, ADMIN, ALICE, None, None)
            .await
            .unwrap();
        let (status, body) = f
            .post("org.atgrp.requestJoin", ALICE, json!({"group": G}))
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("Banned"))
        );
        let (_, body) = f
            .post(
                "org.atgrp.requestJoin",
                BOB,
                json!({"group": "did:plc:nope"}),
            )
            .await;
        assert_eq!(body["error"], "GroupNotFound");
        f.deactivate(G).await;
        let (_, body) = f
            .post("org.atgrp.requestJoin", BOB, json!({"group": G}))
            .await;
        assert_eq!(body["error"], "RepoDeactivated");
    }

    #[tokio::test]
    async fn membership_rules_admit_without_review() {
        let f = fixture().await;
        f.add_group("did:plc:partner", "partner.test").await;
        f.stores
            .membership
            .put_membership_rule(MembershipRuleEntry {
                group_did: G.into(),
                id: "partners".into(),
                rule: MembershipRule::GroupMembership {
                    group: "did:plc:partner".into(),
                },
                created_at: rsky_common::now(),
            })
            .await
            .unwrap();
        f.member_of("did:plc:partner", ALICE, &[MEMBER_ROLE]).await;
        let (_, body) = f
            .post("org.atgrp.requestJoin", ALICE, json!({"group": G}))
            .await;
        assert_eq!(body["status"], "admitted", "{body}");
        assert!(body["membership"]["uri"].as_str().unwrap().ends_with(ALICE));
        let (_, body) = f
            .post("org.atgrp.requestJoin", BOB, json!({"group": G}))
            .await;
        assert_eq!(body["status"], "pending");
    }
}
