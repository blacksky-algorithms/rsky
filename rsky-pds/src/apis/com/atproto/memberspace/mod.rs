//! `com.atproto.memberspace.*` routes: member-list management for spaces
//! whose policy is `com.atproto.memberspace.policy` (spec §memberspace).

use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::{SpaceDefRow, SpacePolicy};
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::publish::member_record_key;
use crate::apis::ApiError;
use rocket::State;
use rsky_space::space_id::SpaceId;
use rsky_syntax::did::ensure_valid_did;
use rsky_syntax::record_key::ensure_valid_record_key;

pub mod list_members;
pub mod put_member;
pub mod put_members;
pub mod remove_member;
pub mod remove_members;

/// The most entries a `putMembers`/`removeMembers` call takes (the
/// lexicons' `maxLength`).
pub const MAX_BATCH: usize = 100;

/// Member-list methods only answer for a memberspace space: under a
/// different policy there is no member list to administer. The refusal is
/// `400 PolicyMismatch`, the name upstream `atproto-pds` gives it, so a client
/// can tell it from a malformed request.
pub fn require_memberspace(def: &SpaceDefRow) -> Result<(), ApiError> {
    if matches!(def.policy, SpacePolicy::Memberspace(_)) {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "PolicyMismatch".to_string(),
            format!("space policy {} has no member list", def.policy.type_name()),
        ))
    }
}

/// A member is a DID whose published record has a valid key: another would
/// leave the authority's repo with a path no reader accepts.
pub fn require_member_did(did: &str) -> Result<(), ApiError> {
    if ensure_valid_did(did).is_err() || ensure_valid_record_key(member_record_key(did)).is_err() {
        return Err(ApiError::InvalidRequest(format!("invalid did: {did}")));
    }
    Ok(())
}

pub fn require_batch_size(len: usize) -> Result<(), ApiError> {
    if len > MAX_BATCH {
        return Err(ApiError::InvalidRequest(format!(
            "at most {MAX_BATCH} members a call, got {len}"
        )));
    }
    Ok(())
}

/// Keep a local member's own store's index of the spaces they belong to in
/// step with the member list, so a membership is discoverable through their
/// listSpaces before their first write creates a repo row. Only a local
/// member's store can be written from here; a remote member's PDS learns
/// through its own flows.
pub async fn index_membership(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    space: &SpaceId,
    member: &str,
    joined: bool,
) {
    // A member hosted elsewhere has no store here.
    let Ok(member_reader) = actor_store
        .read(
            member.to_string(),
            blobstore_factory.blobstore(member.to_string()),
        )
        .await
    else {
        return;
    };
    let result = if joined {
        member_reader.space.record_joined(space).await
    } else {
        member_reader.space.remove_joined(&space.uri()).await
    };
    warn_unindexed(result, joined);
}

/// Indexing is best effort: the member list has already changed.
fn warn_unindexed(result: anyhow::Result<()>, joined: bool) -> bool {
    let Err(error) = result else {
        return false;
    };
    tracing::warn!(%error, joined, "failed to index membership on the member's store");
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_is_a_did_that_makes_a_record_key() {
        for did in [
            "did:plc:vwzwgnygau7ed7b7wt5ux7y2",
            "did:web:localhost%3A2583",
        ] {
            assert!(require_member_did(did).is_ok(), "{did}");
        }
        let long = format!("did:web:{}", "a".repeat(512));
        for did in [
            "someone.example.com",
            "did:plc:abc/def",
            "did:plc:abc ",
            "did:web:example.com%3A1%3A2",
            &long,
        ] {
            assert!(require_member_did(did).is_err(), "{did}");
        }
    }

    #[test]
    fn only_a_failed_index_is_warned_about() {
        assert!(!warn_unindexed(Ok(()), true));
        assert!(warn_unindexed(Err(anyhow::anyhow!("disk full")), false));
    }
}
