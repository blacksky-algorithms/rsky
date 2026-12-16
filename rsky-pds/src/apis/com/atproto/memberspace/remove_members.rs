use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::oplog_window;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::require_batch_size;
use crate::apis::com::atproto::space::publish::announce;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{parse_space_uri, require_manage, space_def_error};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::rate_limits::{Caller, RateLimits, DELETE_POINTS, SPACE_WRITES};
use crate::space_scope::ManageOp;
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::memberspace::RemoveMembersInput;

/// Remove members, all in one call (0016 beta; the alpha's removeMember does
/// one). DIDs that are not members are ignored. The removed members leave
/// the writer set, and their published records go in one commit.
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.memberspace.removeMembers",
    format = "json",
    data = "<body>"
)]
pub async fn memberspace_remove_members(
    body: Json<RemoveMembersInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<(), ApiError> {
    let RemoveMembersInput { space, dids } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    require_manage(&credentials, &did, &space_id, ManageOp::Update)?;
    require_batch_size(dids.len())?;
    let points = DELETE_POINTS * dids.len() as u32;
    limits
        .consume_all(&SPACE_WRITES, &did, points, caller.bypass)
        .await?;
    let held = actor_store
        .transact_space(&did)
        .await
        .map_err(repo_not_found)?;
    let change = held
        .space
        .remove_members(&space_id, dids, oplog_window())
        .await
        .map_err(space_def_error)?;
    let store = held.space.clone();
    // Holds the account's write lock.
    drop(held);
    announce(
        actor_store,
        blobstore_factory,
        write_notices,
        &store,
        &space_id,
        change,
    )
    .await;
    Ok(())
}
