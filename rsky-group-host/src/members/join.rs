//! Asking to join, and deciding who waits.

use super::handlers::entry;
use super::rules::{admits, ActorFacts};
use super::{
    authorize, commit, ensure_active_group, extract_actor_did, member_view, page_limit,
    MEMBERS_SPACE,
};
use crate::error::{GroupHostError, Result};
use crate::policy::GroupAction;
use crate::state::AppState;
use crate::store::membership::{
    Invite, JoinRequest, Member, JOIN_APPROVED, JOIN_CANCELLED, JOIN_DENIED, MEMBER_ROLE,
};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::common::{EmptyOutput, GroupInput, GroupPageParams, MemberView};
use rsky_lexicon::org::atgrp::membership::{
    GetJoinRequestOutput, GroupMemberInput, JoinRequestView, ListJoinRequestsOutput,
    RequestJoinInput, RequestJoinOutput, JOIN_ADMITTED, JOIN_PENDING,
};
use rsky_syntax::aturi::AtUri;

pub fn join_request_view(r: JoinRequest) -> JoinRequestView {
    JoinRequestView {
        member: r.actor_did,
        created_at: r.created_at,
        message: r.message,
    }
}

/// Makes `member_did` a member with `roles`, closes any request they had
/// waiting, and announces the change.
pub async fn admit(
    state: &AppState,
    group_did: &str,
    member_did: &str,
    roles: Vec<String>,
    decided_by: &str,
) -> Result<MemberView> {
    state
        .membership_store
        .put_member(Member {
            group_did: group_did.to_string(),
            actor_did: member_did.to_string(),
            roles,
            joined_at: rsky_common::now(),
        })
        .await?;
    state
        .membership_store
        .resolve_join_request(group_did, member_did, JOIN_APPROVED, decided_by)
        .await?;
    commit(state, group_did, MEMBERS_SPACE).await?;
    tracing::info!(
        group = group_did,
        member = member_did,
        by = decided_by,
        "admitted member"
    );
    Ok(member_view(entry(state, group_did, member_did).await?))
}

/// Fails unless `actor_did` may join at all: active group, not banned, not
/// already a member.
pub async fn ensure_may_join(state: &AppState, group_did: &str, actor_did: &str) -> Result<()> {
    ensure_active_group(state, group_did).await?;
    if state.policy.is_banned(group_did, actor_did).await? {
        return Err(GroupHostError::Banned(actor_did.to_string()));
    }
    if state
        .membership_store
        .get_member(group_did, actor_did)
        .await?
        .is_some()
    {
        return Err(GroupHostError::Conflict(format!(
            "{actor_did} is a member already"
        )));
    }
    Ok(())
}

/// The invite code in `invite`, which is a code or an `at://` URI whose
/// record key is one.
fn invite_code(invite: &str) -> Result<String> {
    if !invite.starts_with("at://") {
        return Ok(invite.to_string());
    }
    let uri = AtUri::new(invite.to_string(), None)
        .map_err(|e| GroupHostError::InvalidInvite(format!("bad invite URI: {e}")))?;
    match uri.get_rkey() {
        rkey if rkey.is_empty() => Err(GroupHostError::InvalidInvite(
            "invite URI has no record key".into(),
        )),
        rkey => Ok(rkey),
    }
}

/// Spends one use of the invite `code` for `actor_did` and admits them
/// with its role.
pub async fn redeem(
    state: &AppState,
    group_did: &str,
    actor_did: &str,
    code: &str,
) -> Result<MemberView> {
    let invite = state
        .membership_store
        .get_invite(group_did, code)
        .await?
        .ok_or_else(|| GroupHostError::InvalidInvite("no such invite".into()))?;
    if invite
        .invitee_did
        .as_deref()
        .is_some_and(|d| d != actor_did)
    {
        return Err(GroupHostError::InvalidInvite(
            "invite is addressed to another account".into(),
        ));
    }
    let Invite { role, .. } = state
        .membership_store
        .redeem_invite(group_did, code)
        .await?
        .ok_or_else(|| {
            GroupHostError::InvalidInvite("invite is expired, used, or revoked".into())
        })?;
    let roles = vec![role.unwrap_or_else(|| MEMBER_ROLE.to_string())];
    admit(state, group_did, actor_did, roles, &invite.created_by).await
}

/// What the host knows of `actor_did` without asking the network.
async fn local_facts(state: &AppState, actor_did: &str) -> Result<ActorFacts> {
    Ok(ActorFacts {
        did: actor_did.to_string(),
        handle: state
            .membership_store
            .find_actor(actor_did)
            .await?
            .and_then(|a| a.handle),
        groups: state.membership_store.actor_groups(actor_did).await?,
        ..Default::default()
    })
}

pub async fn request_join(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<RequestJoinInput>,
) -> Result<Json<RequestJoinOutput>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    ensure_may_join(&state, group, &actor).await?;

    let named = input.invite.as_deref().map(invite_code).transpose()?;
    let waiting = state
        .membership_store
        .invites_for(&actor, Some(group))
        .await?;
    if let Some(code) = named.or_else(|| waiting.first().map(|i| i.code.clone())) {
        let member = redeem(&state, group, &actor, &code).await?;
        return Ok(Json(admitted(member)));
    }

    let rules: Vec<_> = state
        .membership_store
        .list_membership_rules(group)
        .await?
        .into_iter()
        .map(|r| r.rule)
        .collect();
    if admits(
        &rules,
        &local_facts(&state, &actor).await?,
        chrono::Utc::now(),
    ) {
        let member = admit(&state, group, &actor, vec![MEMBER_ROLE.into()], group).await?;
        return Ok(Json(admitted(member)));
    }

    let request = JoinRequest {
        group_did: group.to_string(),
        actor_did: actor.clone(),
        message: input.message,
        created_at: rsky_common::now(),
    };
    state
        .membership_store
        .put_join_request(request.clone())
        .await?;
    tracing::info!(group, member = %actor, "join request pending");
    Ok(Json(RequestJoinOutput {
        status: JOIN_PENDING.into(),
        request: Some(join_request_view(request)),
        member: None,
    }))
}

fn admitted(member: MemberView) -> RequestJoinOutput {
    RequestJoinOutput {
        status: JOIN_ADMITTED.into(),
        request: None,
        member: Some(member),
    }
}

fn no_request(did: &str) -> GroupHostError {
    GroupHostError::NotFound(format!("no pending join request from {did}"))
}

pub async fn cancel_join_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<GroupInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    if !state
        .membership_store
        .resolve_join_request(&input.group, &actor, JOIN_CANCELLED, &actor)
        .await?
    {
        return Err(no_request(&actor));
    }
    Ok(Json(EmptyOutput {}))
}

pub async fn deny_join_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<GroupMemberInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &input.group, &actor, GroupAction::ManageMembers).await?;
    if !state
        .membership_store
        .resolve_join_request(&input.group, &input.member, JOIN_DENIED, &actor)
        .await?
    {
        return Err(no_request(&input.member));
    }
    tracing::info!(group = %input.group, member = %input.member, by = %actor, "join request denied");
    Ok(Json(EmptyOutput {}))
}

pub async fn approve_join_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<GroupMemberInput>,
) -> Result<Json<MemberView>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageMembers).await?;
    if state
        .membership_store
        .get_join_request(group, &input.member)
        .await?
        .is_none()
    {
        return Err(no_request(&input.member));
    }
    ensure_may_join(&state, group, &input.member).await?;
    let member = admit(
        &state,
        group,
        &input.member,
        vec![MEMBER_ROLE.into()],
        &actor,
    )
    .await?;
    Ok(Json(member))
}

pub async fn list_join_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GroupPageParams>,
) -> Result<Json<ListJoinRequestsOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ManageMembers).await?;
    let page = state
        .membership_store
        .list_join_requests(&p.group, p.cursor.as_deref(), page_limit(p.limit))
        .await?;
    Ok(Json(ListJoinRequestsOutput {
        cursor: page.cursor,
        requests: page.items.into_iter().map(join_request_view).collect(),
    }))
}

pub async fn get_join_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GroupInput>,
) -> Result<Json<GetJoinRequestOutput>> {
    let actor = extract_actor_did(&headers)?;
    let request = state
        .membership_store
        .get_join_request(&p.group, &actor)
        .await?
        .map(join_request_view);
    Ok(Json(GetJoinRequestOutput { request }))
}

#[cfg(test)]
mod tests {
    use crate::members::test_support::{Fixture, HookCall, G};
    use crate::store::membership::{MembershipRuleEntry, ADMIN_ROLE, MEMBER_ROLE, MODERATOR_ROLE};
    use axum::http::StatusCode;
    use rsky_lexicon::org::atgrp::membership::MembershipRule;
    use serde_json::json;

    const ADMIN: &str = "did:plc:admin";
    const MODERATOR: &str = "did:plc:mod";
    const ALICE: &str = "did:plc:alice";
    const BOB: &str = "did:plc:bob";

    async fn fixture() -> Fixture {
        let f = Fixture::new().await;
        f.member(ADMIN, &[ADMIN_ROLE]).await;
        f.member(MODERATOR, &[MODERATOR_ROLE]).await;
        f
    }

    #[tokio::test]
    async fn request_list_approve_deny_cancel() {
        let f = fixture().await;
        let (status, body) = f
            .post(
                "org.atgrp.requestJoin",
                ALICE,
                json!({"group": G, "message": "hi"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "pending");
        assert_eq!(body["request"]["member"], ALICE);
        assert_eq!(body["request"]["message"], "hi");
        f.post("org.atgrp.group.requestJoin", BOB, json!({"group": G}))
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
        assert_eq!(page["requests"][0]["member"], ALICE);
        assert_eq!(page["cursor"], ALICE);

        let (status, member) = f
            .post(
                "org.atgrp.approveJoinRequest",
                MODERATOR,
                json!({"group": G, "member": ALICE}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{member}");
        assert_eq!(member["roles"], json!([{"role": "member"}]));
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
        assert_eq!(again["error"], "Conflict");

        let deny = json!({"group": G, "member": BOB});
        let (status, _) = f
            .post("org.atgrp.denyJoinRequest", MODERATOR, deny.clone())
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = f
            .post("org.atgrp.denyJoinRequest", MODERATOR, deny.clone())
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = f
            .post("org.atgrp.approveJoinRequest", MODERATOR, deny)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        f.post("org.atgrp.requestJoin", BOB, json!({"group": G}))
            .await;
        let (status, _) = f
            .post("org.atgrp.cancelJoinRequest", BOB, json!({"group": G}))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = f
            .post("org.atgrp.cancelJoinRequest", BOB, json!({"group": G}))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    #[tokio::test]
    async fn banned_and_unknown_groups_cannot_be_joined() {
        let f = fixture().await;
        f.post(
            "org.atgrp.internal.banMember",
            ADMIN,
            json!({"group": G, "subject": ALICE}),
        )
        .await;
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
                ALICE,
                json!({"group": "did:plc:nope"}),
            )
            .await;
        assert_eq!(body["error"], "GroupNotFound");
        f.deactivate(G);
        let (_, body) = f
            .post("org.atgrp.requestJoin", BOB, json!({"group": G}))
            .await;
        assert_eq!(body["error"], "RepoDeactivated");
    }

    #[tokio::test]
    async fn membership_rules_admit_without_review() {
        let f = fixture().await;
        f.lifecycle.add("did:plc:partner", "partner.groups.test");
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
        f.stores
            .membership
            .put_member(crate::store::membership::Member {
                group_did: "did:plc:partner".into(),
                actor_did: ALICE.into(),
                roles: vec![MEMBER_ROLE.into()],
                joined_at: rsky_common::now(),
            })
            .await
            .unwrap();
        let (_, body) = f
            .post("org.atgrp.requestJoin", ALICE, json!({"group": G}))
            .await;
        assert_eq!(body["status"], "admitted", "{body}");
        let (_, body) = f
            .post("org.atgrp.requestJoin", BOB, json!({"group": G}))
            .await;
        assert_eq!(body["status"], "pending");
    }

    #[test]
    fn invite_codes_come_from_uris_or_stand_alone() {
        assert_eq!(super::invite_code("abc").unwrap(), "abc");
        assert_eq!(
            super::invite_code("at://did:plc:g/org.atgrp.invite/xyz").unwrap(),
            "xyz"
        );
        assert!(super::invite_code("at://").is_err());
    }
}
