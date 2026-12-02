//! Invites: one per invitee, the group's `org.atgrp.invite` record in the
//! invitee's inbox. A waiting invite admits its invitee whatever the join
//! policy, so long as the one who wrote it may still invite.

use super::{
    actor_view, ensure_active_group, future_datetime, member_roles, next_tid, page_limit, require,
    ApiError, ApiResult,
};
use crate::auth::Xrpc;
use crate::policy::{actions_for, NS};
use crate::state::AppState;
use crate::store::membership::Invite;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rsky_lexicon::org::atgrp::common::{EmptyOutput, GroupInput, GroupPageParams, GroupViewBasic};
use rsky_lexicon::org::atgrp::membership::{
    ActorInvite, GetActorInvitesOutput, GetActorInvitesParams, InviteRecord, InviteView,
    ListInvitesOutput, INVITE_COLLECTION,
};

/// Someone's inbox: where groups' invites to them arrive.
pub fn inbox_of(did: &str) -> String {
    format!("at://{did}/space/{NS}.invites/self")
}

/// Where `invite` is: the group's record in the invitee's inbox.
pub fn invite_uri(invite: &Invite) -> String {
    format!(
        "{}/{}/{INVITE_COLLECTION}/{}",
        inbox_of(&invite.invitee_did),
        invite.group_did,
        invite.rkey
    )
}

fn view(invite: Invite) -> InviteView {
    InviteView {
        uri: invite_uri(&invite),
        invitee: invite.invitee_did.clone(),
        message: invite.message,
        expires_at: invite.expires_at,
        created_at: invite.created_at,
        actor: None,
    }
}

/// Whether `inviter` may still invite to the group: one no longer in it,
/// or banned, may not; any other failure is the caller's.
async fn still_invites(state: &AppState, group_did: &str, inviter: &str) -> ApiResult<bool> {
    let roles = match member_roles(state, group_did, inviter).await {
        Ok(roles) => roles,
        Err(e) if e.status == StatusCode::FORBIDDEN => return Ok(false),
        Err(e) => return Err(e),
    };
    let grants = state.membership_store.grants(group_did).await?;
    Ok(actions_for(&grants, &roles).contains("invite"))
}

/// The group's invite to `did`, if one waits, has not lapsed, and its
/// writer may still invite; one that fails either is taken back.
pub async fn waiting_invite(
    state: &AppState,
    group_did: &str,
    did: &str,
) -> ApiResult<Option<Invite>> {
    let Some(invite) = state.membership_store.get_invite(group_did, did).await? else {
        return Ok(None);
    };
    let lapsed = !crate::policy::still_running(invite.expires_at.as_deref());
    if lapsed || !still_invites(state, group_did, &invite.created_by).await? {
        state.membership_store.delete_invite(group_did, did).await?;
        tracing::info!(
            group = group_did,
            invitee = did,
            lapsed,
            "invite taken back"
        );
        return Ok(None);
    }
    Ok(Some(invite))
}

/// Writes the group's invite to `invitee` from `writer_did`, whose roles
/// grant `invite`, replacing any waiting. The invite's URI.
pub async fn write_invite(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    invitee: &str,
    record: InviteRecord,
) -> ApiResult<String> {
    require(state, group_did, writer_did, "invite").await?;
    if rsky_syntax::did::ensure_valid_did(invitee).is_err() {
        return Err(ApiError::invalid("an inbox is an account's"));
    }
    if state
        .membership_store
        .get_member(group_did, invitee)
        .await?
        .is_some()
    {
        return Err(ApiError::bad("AlreadyMember", "they are a member already"));
    }
    if state.policy.is_banned(group_did, invitee).await? {
        return Err(crate::error::GroupHostError::Banned(invitee.into()).into());
    }
    let expires_at = record
        .expires_at
        .as_deref()
        .map(future_datetime)
        .transpose()?;
    let invite = Invite {
        group_did: group_did.into(),
        invitee_did: invitee.into(),
        rkey: next_tid(),
        created_by: writer_did.into(),
        message: record.message,
        expires_at,
        created_at: rsky_common::now(),
        seq: 0,
    };
    state.membership_store.put_invite(invite.clone()).await?;
    tracing::info!(
        group = group_did,
        invitee,
        by = writer_did,
        "invite written"
    );
    Ok(invite_uri(&invite))
}

/// Takes back the group's invite to `invitee`, for a writer holding `invite`.
pub async fn take_back_invite(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    invitee: &str,
) -> ApiResult<()> {
    require(state, group_did, writer_did, "invite").await?;
    match state
        .membership_store
        .delete_invite(group_did, invitee)
        .await?
    {
        true => Ok(()),
        false => Err(ApiError::bad("InviteNotFound", "no invite to them waits")),
    }
}

pub async fn list_invites(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GroupPageParams>,
) -> ApiResult<Json<ListInvitesOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    require(&state, &p.group, &me, "invite").await?;
    let page = state
        .membership_store
        .list_invites(&p.group, p.cursor.as_deref(), page_limit(p.limit))
        .await
        .map_err(|_| ApiError::invalid("a cursor this host gave"))?;
    let mut invites = Vec::with_capacity(page.items.len());
    for invite in page.items {
        let handle = state
            .membership_store
            .find_actor(&invite.invitee_did)
            .await?
            .and_then(|a| a.handle);
        let actor = actor_view(invite.invitee_did.clone(), handle);
        invites.push(InviteView {
            actor: Some(actor),
            ..view(invite)
        });
    }
    Ok(Json(ListInvitesOutput {
        cursor: page.cursor,
        invites,
    }))
}

pub async fn get_actor_invites(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GetActorInvitesParams>,
) -> ApiResult<Json<GetActorInvitesOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    let mut invites = Vec::new();
    for invite in state.membership_store.invites_to(&me).await? {
        if p.group.as_ref().is_some_and(|g| *g != invite.group_did) {
            continue;
        }
        let Some(group) = state.lifecycle_store.get_group(&invite.group_did).await? else {
            continue;
        };
        if group.status != crate::store::lifecycle::GroupStatus::Active {
            continue;
        }
        invites.push(ActorInvite {
            group: GroupViewBasic {
                did: group.did,
                handle: group.handle,
                address: None,
                display_name: None,
                avatar: None,
                url: None,
                member_count: None,
                sample_members: None,
            },
            message: invite.message,
            created_at: invite.created_at,
        });
    }
    Ok(Json(GetActorInvitesOutput { invites }))
}

/// Turns down the group's invite to the caller. The group may invite them
/// again.
pub async fn decline_invite(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<GroupInput>,
) -> ApiResult<Json<EmptyOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    ensure_active_group(&state, &input.group).await?;
    match state
        .membership_store
        .delete_invite(&input.group, &me)
        .await?
    {
        true => Ok(Json(EmptyOutput {})),
        false => Err(ApiError::bad("InviteNotFound", "no invite to you waits")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::test_support::{Fixture, G};
    use crate::members::writes::{write_members, MemberWrite};
    use crate::store::membership::{ADMIN_ROLE, MEMBER_ROLE};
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

    fn record(expires_at: Option<&str>) -> InviteRecord {
        InviteRecord {
            message: Some("come".into()),
            expires_at: expires_at.map(String::from),
            created_at: rsky_common::now(),
        }
    }

    #[tokio::test]
    async fn store_failures_keep_the_invite() {
        use crate::store::testing::Faulty;
        use crate::store::MembershipStore;
        let mut f = fixture().await;
        write_invite(&f.state, G, ADMIN, ALICE, record(None))
            .await
            .unwrap();
        let healthy = f.state.membership_store.clone();
        let failing: Faulty<dyn MembershipStore> =
            Faulty::new(healthy.clone()).failing("get_member");
        f.state.membership_store = std::sync::Arc::new(failing);
        let err = waiting_invite(&f.state, G, ALICE).await.unwrap_err();
        assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
        f.state.membership_store = healthy;
        assert!(waiting_invite(&f.state, G, ALICE).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn an_invite_admits_by_its_uri_or_unnamed() {
        let f = fixture().await;
        let uri = write_invite(&f.state, G, MODERATOR, ALICE, record(None))
            .await
            .unwrap();
        assert!(uri.starts_with(&format!(
            "at://{ALICE}/space/org.atgrp.invites/self/{G}/org.atgrp.invite/"
        )));
        write_invite(&f.state, G, MODERATOR, BOB, record(None))
            .await
            .unwrap();

        let (_, body) = f
            .post(
                "org.atgrp.requestJoin",
                ALICE,
                json!({"group": G, "invite": "at://nope"}),
            )
            .await;
        assert_eq!(body["error"], "InvalidInvite");
        let (status, body) = f
            .post(
                "org.atgrp.requestJoin",
                ALICE,
                json!({"group": G, "invite": uri}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "admitted");
        assert!(body["membership"]["cid"].is_string());
        assert!(f
            .stores
            .membership
            .get_invite(G, ALICE)
            .await
            .unwrap()
            .is_none());
        let (_, body) = f
            .post("org.atgrp.requestJoin", BOB, json!({"group": G}))
            .await;
        assert_eq!(body["status"], "admitted");
    }

    #[tokio::test]
    async fn invite_writes_are_checked() {
        let f = fixture().await;
        f.member("did:plc:plain", &[MEMBER_ROLE]).await;
        let e = |r: ApiResult<String>| r.unwrap_err().error;
        assert_eq!(
            e(write_invite(&f.state, G, "did:plc:plain", ALICE, record(None)).await),
            "Forbidden"
        );
        assert_eq!(
            e(write_invite(&f.state, G, MODERATOR, ADMIN, record(None)).await),
            "AlreadyMember"
        );
        assert_eq!(
            e(write_invite(&f.state, G, MODERATOR, "nope", record(None)).await),
            "InvalidRequest"
        );
        assert_eq!(
            e(write_invite(
                &f.state,
                G,
                MODERATOR,
                ALICE,
                record(Some("2000-01-01T00:00:00Z"))
            )
            .await),
            "InvalidRequest"
        );
        assert_eq!(
            e(write_invite(&f.state, G, MODERATOR, ALICE, record(Some("soon"))).await),
            "InvalidRequest"
        );
        write_invite(
            &f.state,
            G,
            MODERATOR,
            ALICE,
            record(Some("2999-01-01T05:00:00+05:00")),
        )
        .await
        .unwrap();
        let stored = f
            .stores
            .membership
            .get_invite(G, ALICE)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.expires_at.as_deref(),
            Some("2999-01-01T00:00:00.000Z")
        );
        take_back_invite(&f.state, G, MODERATOR, ALICE)
            .await
            .unwrap();
        assert_eq!(
            take_back_invite(&f.state, G, MODERATOR, ALICE)
                .await
                .unwrap_err()
                .error,
            "InviteNotFound"
        );
    }

    #[tokio::test]
    async fn invites_lapse_when_their_writer_can_no_longer_invite() {
        let f = fixture().await;
        let uri = write_invite(&f.state, G, MODERATOR, ALICE, record(None))
            .await
            .unwrap();
        let demote = MemberWrite::PutMembership {
            member: MODERATOR.into(),
            roles: vec![MEMBER_ROLE.into()],
        };
        write_members(&f.state, G, ADMIN, vec![demote])
            .await
            .unwrap();
        let (_, body) = f
            .post(
                "org.atgrp.requestJoin",
                ALICE,
                json!({"group": G, "invite": uri}),
            )
            .await;
        assert_eq!(body["error"], "InvalidInvite", "{body}");
        assert!(f
            .stores
            .membership
            .get_invite(G, ALICE)
            .await
            .unwrap()
            .is_none());
        let (_, body) = f
            .post("org.atgrp.requestJoin", ALICE, json!({"group": G}))
            .await;
        assert_eq!(body["status"], "pending");

        write_invite(&f.state, G, ADMIN, BOB, record(None))
            .await
            .unwrap();
        crate::moderation::takedown::ban_member(&f.state, G, ADMIN, ADMIN, None, None)
            .await
            .unwrap_err();
        f.member("did:plc:admin2", &[ADMIN_ROLE, MEMBER_ROLE]).await;
        crate::moderation::takedown::ban_member(&f.state, G, "did:plc:admin2", ADMIN, None, None)
            .await
            .unwrap();
        assert!(waiting_invite(&f.state, G, BOB).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn listing_seeing_and_declining() {
        let f = fixture().await;
        f.add_group("did:plc:off", "off.test").await;
        f.member_of("did:plc:off", ADMIN, &[ADMIN_ROLE, MEMBER_ROLE])
            .await;
        write_invite(&f.state, G, MODERATOR, ALICE, record(None))
            .await
            .unwrap();
        write_invite(&f.state, G, MODERATOR, BOB, record(None))
            .await
            .unwrap();
        write_invite(&f.state, "did:plc:off", ADMIN, ALICE, record(None))
            .await
            .unwrap();
        f.deactivate("did:plc:off").await;

        let list = format!("/xrpc/org.atgrp.internal.listInvites?group={G}&limit=1");
        let (_, page) = f.get(&list, MODERATOR).await;
        assert_eq!(page["invites"][0]["invitee"], BOB);
        assert_eq!(page["invites"][0]["actor"]["did"], BOB);
        let (_, rest) = f
            .get(
                &format!("{list}&cursor={}", page["cursor"].as_str().unwrap()),
                MODERATOR,
            )
            .await;
        assert_eq!(rest["invites"][0]["invitee"], ALICE);
        let (status, _) = f.get(&list, ALICE).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (_, mine) = f
            .get("/xrpc/org.atgrp.internal.getActorInvites", ALICE)
            .await;
        assert_eq!(
            mine,
            json!({"invites": [{"group": {"did": G, "handle": "group.groups.test"},
                                "message": "come", "createdAt": mine["invites"][0]["createdAt"]}]})
        );
        let (_, none) = f
            .get(
                "/xrpc/org.atgrp.internal.getActorInvites?group=did:plc:other",
                ALICE,
            )
            .await;
        assert_eq!(none, json!({"invites": []}));
        let (status, _) = f
            .post(
                "org.atgrp.internal.declineInvite",
                ALICE,
                json!({"group": G}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = f
            .post(
                "org.atgrp.internal.declineInvite",
                ALICE,
                json!({"group": G}),
            )
            .await;
        assert_eq!(body["error"], "InviteNotFound");
    }
}
