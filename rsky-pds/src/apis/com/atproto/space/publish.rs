//! Publishing policy state as records (spec §Publishing to readers).
//!
//! `memberspace.publishPolicy`/`publishMembers` and
//! `managedspace.publishPolicy` make the authority's PDS write
//! `com.atproto.space.policy`/`self` and `com.atproto.memberspace.member`/
//! `{did}` records into the authority's own repo in the space, where they
//! sync to readers like any other record. The config stays the source of
//! truth; the records are a copy the PDS keeps in sync.

use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::config::{
    member_record, policy_record, publishes_members, publishes_policy, POLICY_RECORD_KEY,
};
pub use crate::actor_store::space::config::{
    member_record_key, ConfigChange, MANAGED_COLLECTIONS, MEMBER_COLLECTION, POLICY_COLLECTION,
};
use crate::actor_store::space::{MemberRow, SpacePolicy, SpaceStore, SpaceWrite};
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::index_membership;
use crate::apis::com::atproto::space::space_def_error;
use crate::apis::ApiError;
use crate::write_notices::WriteNotices;
use rocket::State;
use rsky_space::space_id::SpaceId;
use serde_json::Value;

/// Direct CRUD writes of the managed collections into the authority's own
/// repo are rejected: only the PDS's publishing path writes them (spec
/// §Publishing to readers). Members may still write the types into their own
/// repos, where readers ignore them.
pub fn reject_managed_collections(
    space: &SpaceId,
    repo_did: &str,
    collection: &str,
) -> Result<(), ApiError> {
    if repo_did == space.authority && MANAGED_COLLECTIONS.contains(&collection) {
        Err(ApiError::InvalidRequest(format!(
            "{collection} records are managed by the space's policy"
        )))
    } else {
        Ok(())
    }
}

/// The member records a memberspace publishes, keyed by record key: one per
/// member, the authority excepted.
async fn member_records(
    space_store: &SpaceStore,
    space: &SpaceId,
) -> Result<Vec<(String, Value)>, ApiError> {
    let mut records = Vec::new();
    let mut cursor = None;
    loop {
        let page = space_store
            .list_members(&space.uri(), 500, cursor.clone())
            .await
            .map_err(space_def_error)?;
        let full_page = page.len() == 500;
        for MemberRow {
            did, read, write, ..
        } in &page
        {
            // The authority is never published as its own member; a row
            // for it predates `createSpace` no longer seeding one.
            if *did == space.authority {
                continue;
            }
            records.push((member_record_key(did), member_record(*read, *write)));
        }
        cursor = page.last().map(|row| row.did.clone());
        if !full_page {
            return Ok(records);
        }
    }
}

/// The policy and member records `policy` publishes, as creates into a repo
/// that holds none of them: an imported repo, whose archive's copies were
/// dropped.
pub async fn published_creates(
    space_store: &SpaceStore,
    space: &SpaceId,
    policy: &SpacePolicy,
) -> Result<Vec<SpaceWrite>, ApiError> {
    let mut writes = Vec::new();
    if publishes_policy(policy) {
        writes.push(SpaceWrite::Create {
            collection: POLICY_COLLECTION.to_string(),
            rkey: POLICY_RECORD_KEY.to_string(),
            value: policy_record(policy),
        });
    }
    if publishes_members(policy) {
        for (rkey, value) in member_records(space_store, space).await? {
            writes.push(SpaceWrite::Create {
                collection: MEMBER_COLLECTION.to_string(),
                rkey,
                value,
            });
        }
    }
    Ok(writes)
}

/// Tells the syncers of the writers `change` removed and of its commit, then
/// has the members hosted here list the space, or no longer.
pub async fn announce(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    store: &SpaceStore,
    space: &SpaceId,
    change: ConfigChange,
) {
    for (did, advance) in change.removed_writers {
        write_notices
            .syncers
            .tell_removed(store, space, &did, advance)
            .await;
    }
    if let Some(commit) = &change.commit {
        write_notices.tell(store, space, commit).await;
    }
    for (members, joined) in [(change.joined, true), (change.left, false)] {
        for member in members {
            index_membership(actor_store, blobstore_factory, space, &member, joined).await;
        }
    }
}
