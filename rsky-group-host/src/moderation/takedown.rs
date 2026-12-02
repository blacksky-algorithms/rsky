//! Bans: host state that keeps an account out of a group, taking its
//! access away at once. Taking a subject down or restoring it is a
//! `!takedown` label written or negated ([`super::labels::write_label`]).

use super::audit;
use super::revocation::Removal;
use crate::members::writes::{apply, MemberWrite};
use crate::members::{future_datetime, require, ApiError, ApiResult};
use crate::state::AppState;
use crate::store::membership::JOIN_DENIED;
use crate::store::moderation::Ban;

/// Bans `target` from the group, for a writer holding `eject` who may take
/// each of `target`'s roles: their access is revoked and the ban recorded
/// before their membership, any request to join, and any invite go.
pub async fn ban_member(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    target: &str,
    reason: Option<String>,
    expires_at: Option<&str>,
) -> ApiResult<String> {
    let roles = require(state, group_did, writer_did, "eject").await?;
    if rsky_syntax::did::ensure_valid_did(target).is_err() {
        return Err(ApiError::invalid("only accounts can be banned"));
    }
    let expires_at = expires_at.map(future_datetime).transpose()?;
    let member = state.membership_store.get_member(group_did, target).await?;
    let writes = match member {
        Some(_) => vec![MemberWrite::DeleteMembership {
            member: target.into(),
        }],
        None => Vec::new(),
    };
    let removal = Removal {
        target: target.into(),
        ban: Some(Ban {
            group_did: group_did.into(),
            actor_did: target.into(),
            reason,
            created_by: writer_did.into(),
            created_at: rsky_common::now(),
            expires_at,
        }),
    };
    let out = apply(
        state,
        group_did,
        Some(roles),
        writer_did,
        writes,
        Some(removal),
    )
    .await?;
    state
        .membership_store
        .resolve_join_request(group_did, target, JOIN_DENIED, writer_did)
        .await?;
    state
        .membership_store
        .delete_invite(group_did, target)
        .await?;
    Ok(out.rev)
}

/// Lifts a ban, for a writer holding `eject`.
pub async fn unban_member(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    target: &str,
) -> ApiResult<()> {
    require(state, group_did, writer_did, "eject").await?;
    if !state.moderation_store.remove_ban(group_did, target).await? {
        return Err(ApiError::invalid(format!("{target} is not banned")));
    }
    audit(
        state,
        group_did,
        target,
        writer_did,
        "unban",
        serde_json::Value::Null,
        None,
    )
    .await?;
    tracing::info!(group = group_did, target, by = writer_did, "ban lifted");
    Ok(())
}
