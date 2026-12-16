use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::{oplog_window, SpacePolicy};
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::host::parse_policy;
use crate::apis::com::atproto::space::publish::announce;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{parse_space_uri, require_manage, space_def_error};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::space_scope::ManageOp;
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::UpdateSpaceInput;

/// Replace a space's policy object wholesale. Same `$type` is a config
/// change; a different `$type` migrates the policy and discards the previous
/// policy's state, including the member list (spec §Space policy).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.updateSpace",
    format = "json",
    data = "<body>"
)]
pub async fn space_update_space(
    body: Json<UpdateSpaceInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
) -> Result<(), ApiError> {
    let UpdateSpaceInput { space, policy } = body.into_inner();
    replace_policy(
        &space,
        |_| parse_policy(policy),
        auth,
        actor_store,
        blobstore_factory,
        write_notices,
    )
    .await
}

/// Give `space` the policy `next` makes of its current one.
pub async fn replace_policy(
    space: &str,
    next: impl FnOnce(SpacePolicy) -> Result<SpacePolicy, ApiError> + Send,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
) -> Result<(), ApiError> {
    let space_id = parse_space_uri(space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    require_manage(&credentials, &did, &space_id, ManageOp::Update)?;
    let held = actor_store
        .transact_space(&did)
        .await
        .map_err(repo_not_found)?;
    let current = held.space.live_space_def(&space_id.uri()).await;
    let policy = next(current.map_err(space_def_error)?.policy)?;
    let change = held
        .space
        .update_space(&space_id, policy, oplog_window())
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
