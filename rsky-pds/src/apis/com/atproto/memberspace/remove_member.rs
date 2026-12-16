use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::{oplog_window, SpaceStoreError};
use crate::actor_store::ActorStore;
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
use rsky_lexicon::com::atproto::memberspace::RemoveMemberInput;

/// Remove a member; they also leave the writer set (spec §memberspace).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.memberspace.removeMember",
    format = "json",
    data = "<body>"
)]
pub async fn memberspace_remove_member(
    body: Json<RemoveMemberInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<(), ApiError> {
    let RemoveMemberInput { space, did: member } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    limits
        .consume_all(&SPACE_WRITES, &did, DELETE_POINTS, caller.bypass)
        .await?;
    require_manage(&credentials, &did, &space_id, ManageOp::Update)?;
    let held = actor_store
        .transact_space(&did)
        .await
        .map_err(repo_not_found)?;
    let change = held
        .space
        .remove_members(&space_id, vec![member.clone()], oplog_window())
        .await
        .map_err(space_def_error)?;
    if change.left.is_empty() {
        return Err(space_def_error(
            SpaceStoreError::MemberNotFound(member).into(),
        ));
    }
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
