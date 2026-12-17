use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::SpaceWrite;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::publish::reject_managed_collections;
use crate::apis::com::atproto::space::{
    commit_space_writes, open_to_write, parse_space_uri, require_repo_matches_subject,
    space_error,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::rate_limits::{Caller, RateLimits, DELETE_POINTS, SPACE_WRITES};
use crate::space_auth::require_scope;
use crate::space_scope::{SpaceAction, SpaceRequest};
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::{DeleteRecordInput, DeleteRecordOutput};

#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.deleteRecord",
    format = "json",
    data = "<body>"
)]
pub async fn space_delete_record(
    body: Json<DeleteRecordInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<Json<DeleteRecordOutput>, ApiError> {
    let DeleteRecordInput {
        space,
        repo,
        collection,
        rkey,
        swap_record,
    } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    limits
        .consume_all(&SPACE_WRITES, &did, DELETE_POINTS, caller.bypass)
        .await?;
    require_repo_matches_subject(&repo, &did)?;
    reject_managed_collections(&collection)?;
    require_scope(
        &credentials,
        &did,
        &space_id,
        &SpaceRequest::Write {
            action: SpaceAction::Delete,
            collection: collection.clone(),
        },
    )?;
    let store = open_to_write(actor_store, blobstore_factory, &did, &space_id).await?;
    let record = store
        .space
        .get_record(&space_id.uri(), &collection, &rkey)
        .await
        .map_err(space_error)?;
    // Idempotent, as `com.atproto.repo.deleteRecord` is.
    if record.is_none() && swap_record.is_none() {
        return Ok(Json(DeleteRecordOutput { commit: None }));
    }
    let write = SpaceWrite::Delete {
        collection,
        rkey,
        swap_cid: swap_record,
    };
    commit_space_writes(store, write_notices, &space_id, vec![write]).await?;
    Ok(Json(DeleteRecordOutput {
        // This method's lexicon declares an empty output object, and the
        // reference answers `body: {}`.
        commit: None,
    }))
}
