//! Bans, which revoke an account's access at once.

use super::revocation::{revoke_member, Revocation};
use super::{audit, extract_actor_did};
use crate::error::{GroupHostError, Result};
use crate::members::invariants::{actor_roles, ensure_assignable};
use crate::members::{authorize, page_limit};
use crate::policy::GroupAction;
use crate::state::AppState;
use crate::store::moderation::Ban;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::common::{EmptyOutput, GroupPageParams};
use rsky_lexicon::org::atgrp::moderation::{
    BanMemberInput, BanView, ListBansOutput, UnbanMemberInput, UNBAN_EVENT,
};
use serde_json::json;

pub fn ban_view(b: Ban) -> BanView {
    BanView {
        subject: b.actor_did,
        reason: b.reason,
        banned_by: b.created_by,
        created_at: b.created_at,
        expires_at: b.expires_at,
    }
}

/// Bans `subject` from `group_did` and revokes their access. A moderator
/// may not ban someone holding a role they could not assign.
pub async fn ban(
    state: &AppState,
    group_did: &str,
    subject: &str,
    actor_did: &str,
    reason: Option<String>,
    expires_at: Option<String>,
) -> Result<String> {
    if !subject.starts_with("did:") {
        return Err(GroupHostError::BadRequest(
            "only accounts can be banned".into(),
        ));
    }
    if let Some(target) = state
        .membership_store
        .get_member(group_did, subject)
        .await?
    {
        let steward = actor_roles(state, group_did, actor_did).await?;
        for id in &target.roles {
            if let Some(role) = state.membership_store.get_role(group_did, id).await? {
                ensure_assignable(&steward, &role)?;
            }
        }
    }
    revoke_member(
        state,
        group_did,
        subject,
        actor_did,
        Revocation::Ban { reason, expires_at },
    )
    .await
}

pub async fn ban_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<BanMemberInput>,
) -> Result<Json<BanView>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageModeration).await?;
    ban(
        &state,
        group,
        &input.subject,
        &actor,
        input.reason,
        input.expires_at,
    )
    .await?;
    let stored = state
        .moderation_store
        .get_ban(group, &input.subject)
        .await?
        .ok_or_else(|| GroupHostError::Internal("ban was not stored".into()))?;
    Ok(Json(ban_view(stored)))
}

pub async fn unban_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<UnbanMemberInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageModeration).await?;
    if !state
        .moderation_store
        .remove_ban(group, &input.subject)
        .await?
    {
        return Err(GroupHostError::NotFound(format!(
            "{} is not banned",
            input.subject
        )));
    }
    audit(
        &state,
        group,
        &input.subject,
        &actor,
        json!({"$type": UNBAN_EVENT}),
    )
    .await?;
    tracing::info!(group, subject = %input.subject, by = %actor, "ban lifted");
    Ok(Json(EmptyOutput {}))
}

pub async fn list_bans(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GroupPageParams>,
) -> Result<Json<ListBansOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ManageModeration).await?;
    let page = state
        .moderation_store
        .list_bans(&p.group, p.cursor.as_deref(), page_limit(p.limit))
        .await?;
    Ok(Json(ListBansOutput {
        cursor: page.cursor,
        bans: page.items.into_iter().map(ban_view).collect(),
    }))
}
