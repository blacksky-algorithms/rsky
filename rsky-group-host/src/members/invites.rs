//! Invitations: creating, redeeming, declining, and listing them.

use super::invariants::{actor_roles, ensure_may_grant};
use super::join::{ensure_may_join, redeem};
use super::{authorize, extract_actor_did, page_limit};
use crate::error::{GroupHostError, Result};
use crate::policy::GroupAction;
use crate::state::AppState;
use crate::store::membership::{paginate, Invite, INVITE_ACTIVE, INVITE_DECLINED, MEMBER_ROLE};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::common::{EmptyOutput, GroupPageParams, MemberView};
use rsky_lexicon::org::atgrp::membership::{
    CreateInviteInput, GetActorInvitesParams, InviteCodeInput, InviteView, ListInvitesOutput,
};

pub fn invite_view(i: Invite) -> InviteView {
    InviteView {
        code: i.code,
        group: i.group_did,
        inviter: i.created_by,
        invitee: i.invitee_did,
        role: i.role,
        max_uses: i.max_uses,
        uses: i.uses,
        status: i.status,
        expires_at: i.expires_at,
        created_at: i.created_at,
    }
}

pub async fn create_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateInviteInput>,
) -> Result<Json<InviteView>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageMembers).await?;
    if input.max_uses == Some(0) {
        return Err(GroupHostError::BadRequest(
            "maxUses must be positive".into(),
        ));
    }
    let role_id = input.role.unwrap_or_else(|| MEMBER_ROLE.to_string());
    let role = state
        .membership_store
        .get_role(group, &role_id)
        .await?
        .ok_or_else(|| GroupHostError::BadRequest(format!("unknown role: {role_id}")))?;
    ensure_may_grant(&actor_roles(&state, group, &actor).await?, &role)?;

    let invite = Invite {
        group_did: group.to_string(),
        code: uuid::Uuid::new_v4().simple().to_string(),
        created_by: actor,
        invitee_did: input.invitee,
        role: Some(role_id),
        max_uses: input.max_uses,
        uses: 0,
        status: INVITE_ACTIVE.into(),
        created_at: rsky_common::now(),
        expires_at: input.expires_at,
    };
    state.membership_store.put_invite(invite.clone()).await?;
    tracing::info!(group, code = %invite.code, by = %invite.created_by, "invite created");
    Ok(Json(invite_view(invite)))
}

pub async fn redeem_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<InviteCodeInput>,
) -> Result<Json<MemberView>> {
    let actor = extract_actor_did(&headers)?;
    let code = input
        .code
        .ok_or_else(|| GroupHostError::BadRequest("code is required".into()))?;
    ensure_may_join(&state, &input.group, &actor).await?;
    Ok(Json(redeem(&state, &input.group, &actor, &code).await?))
}

/// Declines the named invite addressed to the caller, or every one from
/// the group when none is named.
pub async fn decline_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<InviteCodeInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    let mine = state
        .membership_store
        .invites_for(&actor, Some(&input.group))
        .await?;
    let declined: Vec<_> = mine
        .into_iter()
        .filter(|i| input.code.as_ref().is_none_or(|c| *c == i.code))
        .collect();
    if declined.is_empty() {
        return Err(GroupHostError::NotFound("no such invite".into()));
    }
    for invite in declined {
        state
            .membership_store
            .set_invite_status(&input.group, &invite.code, INVITE_DECLINED)
            .await?;
    }
    Ok(Json(EmptyOutput {}))
}

pub async fn list_invites(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GroupPageParams>,
) -> Result<Json<ListInvitesOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ManageMembers).await?;
    let after = p.cursor.unwrap_or_default();
    let invites: Vec<_> = state
        .membership_store
        .list_invites(&p.group)
        .await?
        .into_iter()
        .filter(|i| i.code > after)
        .collect();
    let page = paginate(invites, page_limit(p.limit), |i| i.code.clone());
    Ok(Json(ListInvitesOutput {
        cursor: page.cursor,
        invites: page.items.into_iter().map(invite_view).collect(),
    }))
}

pub async fn get_actor_invites(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GetActorInvitesParams>,
) -> Result<Json<ListInvitesOutput>> {
    let actor = extract_actor_did(&headers)?;
    let invites = state
        .membership_store
        .invites_for(&actor, p.group.as_deref())
        .await?;
    Ok(Json(ListInvitesOutput {
        cursor: None,
        invites: invites.into_iter().map(invite_view).collect(),
    }))
}

#[cfg(test)]
mod tests {
    use crate::members::test_support::{Fixture, G};
    use crate::store::membership::{ADMIN_ROLE, MODERATOR_ROLE};
    use axum::http::StatusCode;
    use serde_json::json;

    const ADMIN: &str = "did:plc:admin";
    const MODERATOR: &str = "did:plc:mod";
    const ALICE: &str = "did:plc:alice";
    const BOB: &str = "did:plc:bob";
    const CAROL: &str = "did:plc:carol";

    async fn fixture() -> Fixture {
        let f = Fixture::new().await;
        f.member(ADMIN, &[ADMIN_ROLE]).await;
        f.member(MODERATOR, &[MODERATOR_ROLE]).await;
        f
    }

    #[tokio::test]
    async fn open_invite_runs_out_of_uses() {
        let f = fixture().await;
        let (status, invite) = f
            .post(
                "org.atgrp.internal.createInvite",
                MODERATOR,
                json!({"group": G, "maxUses": 2}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{invite}");
        assert_eq!(invite["role"], "member");
        assert_eq!(invite["uses"], 0);
        let code = invite["code"].as_str().unwrap().to_string();
        let redeem = json!({"group": G, "code": code});

        let (status, member) = f
            .post("org.atgrp.internal.redeemInvite", ALICE, redeem.clone())
            .await;
        assert_eq!(status, StatusCode::OK, "{member}");
        assert_eq!(member["actor"]["did"], ALICE);
        let (_, body) = f
            .post("org.atgrp.internal.redeemInvite", ALICE, redeem.clone())
            .await;
        assert_eq!(body["error"], "Conflict");
        let (status, body) = f
            .post(
                "org.atgrp.requestJoin",
                BOB,
                json!({"group": G, "invite": format!("at://{G}/org.atgrp.invite/{code}")}),
            )
            .await;
        assert_eq!(
            (status, body["status"].as_str()),
            (StatusCode::OK, Some("admitted")),
            "{body}"
        );
        let (status, body) = f
            .post("org.atgrp.internal.redeemInvite", CAROL, redeem)
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("InvalidInvite"))
        );

        let (_, listed) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listInvites?group={G}"),
                MODERATOR,
            )
            .await;
        assert_eq!(listed["invites"][0]["uses"], 2);
        let (status, _) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.listInvites?group={G}"),
                ALICE,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (_, body) = f
            .post(
                "org.atgrp.internal.redeemInvite",
                CAROL,
                json!({"group": G}),
            )
            .await;
        assert_eq!(body["error"], "InvalidRequest");
        let (_, body) = f
            .post(
                "org.atgrp.internal.redeemInvite",
                CAROL,
                json!({"group": G, "code": "nope"}),
            )
            .await;
        assert_eq!(body["error"], "InvalidInvite");
    }

    #[tokio::test]
    async fn addressed_invites_redeem_on_request_and_decline() {
        let f = fixture().await;
        let create = |who: &str| json!({"group": G, "invitee": who});
        let (_, for_alice) = f
            .post("org.atgrp.internal.createInvite", ADMIN, create(ALICE))
            .await;
        f.post("org.atgrp.internal.createInvite", ADMIN, create(BOB))
            .await;
        f.post("org.atgrp.internal.createInvite", ADMIN, create(BOB))
            .await;

        let (_, body) = f
            .post(
                "org.atgrp.internal.redeemInvite",
                CAROL,
                json!({"group": G, "code": for_alice["code"]}),
            )
            .await;
        assert_eq!(body["error"], "InvalidInvite");

        let (_, mine) = f
            .get("/xrpc/org.atgrp.internal.getActorInvites", ALICE)
            .await;
        assert_eq!(mine["invites"].as_array().unwrap().len(), 1);
        let (_, body) = f
            .post("org.atgrp.requestJoin", ALICE, json!({"group": G}))
            .await;
        assert_eq!(body["status"], "admitted");

        let (_, bobs) = f
            .get(
                &format!("/xrpc/org.atgrp.internal.getActorInvites?group={G}"),
                BOB,
            )
            .await;
        let first = bobs["invites"][0]["code"].clone();
        let (status, _) = f
            .post(
                "org.atgrp.internal.declineInvite",
                BOB,
                json!({"group": G, "code": first}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, bobs) = f.get("/xrpc/org.atgrp.internal.getActorInvites", BOB).await;
        assert_eq!(bobs["invites"].as_array().unwrap().len(), 1);
        let (status, _) = f
            .post("org.atgrp.internal.declineInvite", BOB, json!({"group": G}))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = f
            .post("org.atgrp.internal.declineInvite", BOB, json!({"group": G}))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, body) = f
            .post("org.atgrp.requestJoin", BOB, json!({"group": G}))
            .await;
        assert_eq!(body["status"], "pending");
    }

    #[tokio::test]
    async fn invites_respect_role_rules_and_paging() {
        let f = fixture().await;
        let (status, body) = f
            .post(
                "org.atgrp.internal.createInvite",
                MODERATOR,
                json!({"group": G, "role": ADMIN_ROLE}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, _) = f
            .post(
                "org.atgrp.internal.createInvite",
                ADMIN,
                json!({"group": G, "role": "ghost"}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = f
            .post(
                "org.atgrp.internal.createInvite",
                ADMIN,
                json!({"group": G, "maxUses": 0}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (_, invite) = f
            .post(
                "org.atgrp.internal.createInvite",
                ADMIN,
                json!({"group": G, "role": ADMIN_ROLE}),
            )
            .await;
        assert_eq!(invite["role"], "admin");
        f.post(
            "org.atgrp.internal.createInvite",
            ADMIN,
            json!({"group": G}),
        )
        .await;
        let uri = format!("/xrpc/org.atgrp.internal.listInvites?group={G}&limit=1");
        let (_, page) = f.get(&uri, ADMIN).await;
        let (_, rest) = f
            .get(
                &format!("{uri}&cursor={}", page["cursor"].as_str().unwrap()),
                ADMIN,
            )
            .await;
        assert_eq!(rest["invites"].as_array().unwrap().len(), 1);
        assert_ne!(rest["invites"][0]["code"], page["invites"][0]["code"]);
    }
}
