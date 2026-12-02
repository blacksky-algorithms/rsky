//! Taking an account out of a group at once: its membership and tokens go
//! together, and co-located syncers hear of it before the call returns.

use crate::error::{GroupHostError, Result};
use crate::members::invariants::ensure_not_last_configurer;
use crate::members::{commit, next_tid, MEMBERS_SPACE};
use crate::state::AppState;
use crate::store::membership::JOIN_DENIED;
use crate::store::moderation::{Ban, ModerationEvent};
use rsky_lexicon::org::atgrp::moderation::{BAN_EVENT, EJECT_EVENT};
use serde_json::json;

/// Every space the group hosts.
pub const ALL_SPACES: &str = "*";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// The member left.
    Leave,
    /// A steward removed the member.
    Remove,
    /// A moderator banned the account, until `expires_at` if given.
    Ban {
        reason: Option<String>,
        expires_at: Option<String>,
    },
}

/// Removes `target_did` from `group_did` (banning them first, for a ban),
/// revokes their tokens, tells the sync hook, and records who did it.
/// Returns the members-space revision.
pub async fn revoke_member(
    state: &AppState,
    group_did: &str,
    target_did: &str,
    actor_did: &str,
    revocation: Revocation,
) -> Result<String> {
    ensure_not_last_configurer(state, group_did, target_did).await?;

    let now = rsky_common::now();
    let (event_type, detail) = match &revocation {
        Revocation::Ban { reason, expires_at } => {
            state
                .moderation_store
                .put_ban(Ban {
                    group_did: group_did.to_string(),
                    actor_did: target_did.to_string(),
                    reason: reason.clone(),
                    created_by: actor_did.to_string(),
                    created_at: now.clone(),
                    expires_at: expires_at.clone(),
                })
                .await?;
            state
                .membership_store
                .resolve_join_request(group_did, target_did, JOIN_DENIED, actor_did)
                .await?;
            (
                BAN_EVENT,
                json!({"$type": BAN_EVENT, "reason": reason, "expiresAt": expires_at}),
            )
        }
        Revocation::Leave | Revocation::Remove => (EJECT_EVENT, json!({"$type": EJECT_EVENT})),
    };
    let removed = state
        .membership_store
        .remove_member(group_did, target_did)
        .await?;

    revoke_tokens(state, group_did, target_did).await?;
    state
        .sync_hook
        .on_credentials_revoked(group_did, ALL_SPACES, &[target_did.to_string()])
        .await?;
    let rev = commit(state, group_did, MEMBERS_SPACE).await?;

    state
        .moderation_store
        .append_event(ModerationEvent {
            id: next_tid(),
            group_did: group_did.to_string(),
            subject: target_did.to_string(),
            actor_did: actor_did.to_string(),
            event_type: event_type.to_string(),
            detail,
            created_at: now,
        })
        .await?;
    tracing::info!(
        group = group_did,
        target = target_did,
        actor = actor_did,
        kind = ?revocation,
        removed,
        rev = %rev,
        "revoked group access"
    );
    Ok(rev)
}

async fn revoke_tokens(state: &AppState, group_did: &str, target_did: &str) -> Result<()> {
    match state
        .auth_store
        .revoke_actor_tokens(group_did, target_did)
        .await
    {
        Ok(ids) => {
            tracing::info!(
                group = group_did,
                target = target_did,
                revoked = ids.len(),
                "revoked tokens"
            );
            Ok(())
        }
        Err(GroupHostError::NotImplemented(what)) => {
            tracing::warn!(group = group_did, target = target_did, store = %what, "token store cannot revoke tokens");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::test_support::{Fixture, HookCall, RecordingAuth, G};
    use crate::store::membership::{ADMIN_ROLE, MEMBER_ROLE};
    use crate::store::{SqliteStores, Stores};
    use std::sync::Arc;

    #[tokio::test]
    async fn ban_runs_the_whole_pipeline() {
        let f = Fixture::new().await;
        f.member("did:plc:admin", &[ADMIN_ROLE]).await;
        f.member("did:plc:t", &[MEMBER_ROLE]).await;
        let rev = revoke_member(
            &f.state,
            G,
            "did:plc:t",
            "did:plc:admin",
            Revocation::Ban {
                reason: Some("spam".into()),
                expires_at: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(
            f.auth.revoked(),
            vec![(G.to_string(), "did:plc:t".to_string())]
        );
        assert_eq!(
            f.hook.calls(),
            vec![
                HookCall::Revoked(G.into(), ALL_SPACES.into(), vec!["did:plc:t".into()]),
                HookCall::Commit(G.into(), MEMBERS_SPACE.into(), rev),
            ]
        );
        let s = &f.stores;
        assert!(s
            .membership
            .get_member(G, "did:plc:t")
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            s.moderation
                .get_ban(G, "did:plc:t")
                .await
                .unwrap()
                .unwrap()
                .reason
                .as_deref(),
            Some("spam")
        );
        let history = s
            .moderation
            .subject_history(G, "did:plc:t", None, 10)
            .await
            .unwrap();
        assert_eq!(history.items[0].event_type, BAN_EVENT);
        assert_eq!(history.items[0].actor_did, "did:plc:admin");
    }

    #[tokio::test]
    async fn last_configurer_stops_the_pipeline_before_anything_changes() {
        let f = Fixture::new().await;
        f.member("did:plc:admin", &[ADMIN_ROLE]).await;
        let err = revoke_member(
            &f.state,
            G,
            "did:plc:admin",
            "did:plc:admin",
            Revocation::Leave,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GroupHostError::LastConfigurer));
        assert!(f.auth.revoked().is_empty());
        assert!(f.hook.calls().is_empty());
        assert!(f
            .stores
            .membership
            .get_member(G, "did:plc:admin")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn unimplemented_token_store_is_tolerated_and_other_errors_are_not() {
        let sqlite: Stores = SqliteStores::open_in_memory().unwrap().into();
        let f = Fixture::with_auth(sqlite.auth.clone()).await;
        f.member("did:plc:t", &[MEMBER_ROLE]).await;
        revoke_member(&f.state, G, "did:plc:t", "did:plc:m", Revocation::Remove)
            .await
            .unwrap();
        assert_eq!(f.hook.calls().len(), 2);

        let failing = Fixture::with_auth(Arc::new(RecordingAuth::failing())).await;
        failing.member("did:plc:t", &[MEMBER_ROLE]).await;
        assert!(matches!(
            revoke_member(
                &failing.state,
                G,
                "did:plc:t",
                "did:plc:m",
                Revocation::Remove
            )
            .await,
            Err(GroupHostError::Storage(_))
        ));
    }
}
