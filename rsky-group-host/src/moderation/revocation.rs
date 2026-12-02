//! Taking an account's access to a group away at once: its tokens are
//! revoked and co-located syncers told before its membership goes, and the
//! event is recorded before anything is removed, so a failure part way
//! leaves the account still in, with nothing lost from the audit trail.

use crate::members::writes::{apply, MemberWrite};
use crate::members::{ensure_active_group, next_tid, ApiError, ApiResult};
use crate::state::AppState;
use crate::store::moderation::{Ban, ModerationEvent};
use rsky_lexicon::org::atgrp::moderation::EJECT_EVENT;
use serde_json::json;

/// Every space the group hosts.
pub const ALL_SPACES: &str = "*";

pub const EJECT: &str = "eject";
pub const BAN: &str = "ban";

/// One account leaving or being put out, with the ban that keeps them out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub target: String,
    pub ban: Option<Ban>,
}

/// Revokes every token `member` holds for the group and tells the sync
/// hook. Fails closed: if the tokens cannot be revoked, nothing else is
/// done.
pub async fn revoke_access(state: &AppState, group_did: &str, member: &str) -> ApiResult<()> {
    let revoked = state
        .auth_store
        .revoke_actor_tokens(group_did, member)
        .await?;
    state
        .sync_hook
        .on_credentials_revoked(group_did, ALL_SPACES, &[member.to_string()])
        .await?;
    tracing::info!(
        group = group_did,
        member,
        tokens = revoked.len(),
        "revoked access"
    );
    Ok(())
}

/// Records `member`'s ejection by `actor_did`, with `removal`'s ban if it
/// has one, in one write.
pub async fn record(
    state: &AppState,
    group_did: &str,
    member: &str,
    actor_did: &str,
    removal: Option<&Removal>,
) -> ApiResult<()> {
    let ban = removal.and_then(|r| r.ban.clone());
    let kind = if ban.is_some() { BAN } else { EJECT };
    let event = ModerationEvent {
        id: next_tid(),
        group_did: group_did.into(),
        subject: member.into(),
        actor_did: actor_did.into(),
        event_type: kind.into(),
        detail: json!({"$type": EJECT_EVENT}),
        cid: None,
        created_at: rsky_common::now(),
    };
    state.moderation_store.record_revocation(ban, event).await?;
    Ok(())
}

/// The caller leaves the group; its last member able to configure it may
/// not.
pub async fn leave(state: &AppState, group_did: &str, me: &str) -> ApiResult<String> {
    ensure_active_group(state, group_did).await?;
    if state
        .membership_store
        .get_member(group_did, me)
        .await?
        .is_none()
    {
        return Err(ApiError::bad("NotAMember", "you are not a member"));
    }
    let write = MemberWrite::DeleteMembership { member: me.into() };
    let removal = Removal {
        target: me.into(),
        ban: None,
    };
    Ok(
        apply(state, group_did, None, me, vec![write], Some(removal))
            .await?
            .rev,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::test_support::{Fixture, HookCall, RecordingAuth, G};
    use crate::store::membership::{ADMIN_ROLE, MEMBER_ROLE};
    use crate::store::{SqliteStores, Stores};
    use std::sync::Arc;

    #[tokio::test]
    async fn leaving_revokes_then_records_then_removes() {
        let f = Fixture::new().await;
        f.member("did:plc:admin", &[ADMIN_ROLE, MEMBER_ROLE]).await;
        f.member("did:plc:t", &[MEMBER_ROLE]).await;
        let rev = leave(&f.state, G, "did:plc:t").await.unwrap();
        assert_eq!(
            f.auth.revoked(),
            vec![(G.to_string(), "did:plc:t".to_string())]
        );
        assert_eq!(
            f.hook.calls(),
            vec![
                HookCall::Revoked(G.into(), ALL_SPACES.into(), vec!["did:plc:t".into()]),
                HookCall::Commit(G.into(), "members".into(), rev),
            ]
        );
        assert!(f
            .stores
            .membership
            .get_member(G, "did:plc:t")
            .await
            .unwrap()
            .is_none());
        let h = f
            .stores
            .moderation
            .subject_history(G, "did:plc:t", None, None, 5)
            .await
            .unwrap();
        assert_eq!(
            (
                h.items[0].event_type.as_str(),
                h.items[0].actor_did.as_str()
            ),
            (EJECT, "did:plc:t")
        );
        assert_eq!(
            leave(&f.state, G, "did:plc:t").await.unwrap_err().error,
            "NotAMember"
        );
    }

    #[tokio::test]
    async fn the_last_configurer_stays_and_nothing_happens() {
        let f = Fixture::new().await;
        f.member("did:plc:admin", &[ADMIN_ROLE, MEMBER_ROLE]).await;
        assert_eq!(
            leave(&f.state, G, "did:plc:admin").await.unwrap_err().error,
            "LastConfigurer"
        );
        assert!(f.auth.revoked().is_empty());
        assert!(f.hook.calls().is_empty());
        let h = f
            .stores
            .moderation
            .subject_history(G, "did:plc:admin", None, None, 5)
            .await
            .unwrap();
        assert!(h.items.is_empty());
    }

    #[tokio::test]
    async fn revocation_fails_closed_on_any_token_store_error() {
        let sqlite: Stores = SqliteStores::open_in_memory().unwrap().into();
        for auth in [sqlite.auth.clone(), Arc::new(RecordingAuth::failing()) as _] {
            let f = Fixture::with_auth(auth).await;
            f.member("did:plc:t", &[MEMBER_ROLE]).await;
            assert!(leave(&f.state, G, "did:plc:t").await.is_err());
            assert!(f
                .stores
                .membership
                .get_member(G, "did:plc:t")
                .await
                .unwrap()
                .is_some());
            assert!(f.hook.calls().is_empty());
            let h = f
                .stores
                .moderation
                .subject_history(G, "did:plc:t", None, None, 5)
                .await
                .unwrap();
            assert!(h.items.is_empty());
        }
    }
}
