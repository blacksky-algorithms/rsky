use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::SpaceWrite;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::publish::reject_managed_collections;
use crate::apis::com::atproto::space::{
    commit_space_writes, open_to_write, parse_space_uri, prepare_space_record,
    require_repo_matches_subject, space_error, valid_key_part,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::rate_limits::{Caller, RateLimits, SPACE_WRITES, UPDATE_POINTS};
use crate::space_auth::require_scope;
use crate::space_scope::{SpaceAction, SpaceRequest};
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::{PutRecordInput, PutRecordOutput};
use rsky_syntax::nsid::ensure_valid_nsid;

/// Create or update a record in the caller's permissioned repo.
#[tracing::instrument(skip_all)]
#[rocket::post("/xrpc/com.atproto.space.putRecord", format = "json", data = "<body>")]
pub async fn space_put_record(
    body: Json<PutRecordInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<Json<PutRecordOutput>, ApiError> {
    let PutRecordInput {
        space,
        repo,
        collection,
        rkey,
        validate,
        record,
        swap_record,
    } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    limits
        .consume_all(&SPACE_WRITES, &did, UPDATE_POINTS, caller.bypass)
        .await?;
    require_repo_matches_subject(&repo, &did)?;
    reject_managed_collections(&collection)?;
    if ensure_valid_nsid(&collection).is_err() {
        return Err(ApiError::InvalidRequest(format!(
            "invalid collection: {collection}"
        )));
    }
    if !valid_key_part(&rkey, 512) {
        return Err(ApiError::InvalidRequest(format!("invalid rkey: {rkey}")));
    }
    let record = prepare_space_record(&collection, record, validate)?;
    let store = open_to_write(actor_store, blobstore_factory, &did, &space_id).await?;
    let exists = store
        .space
        .get_record(&space_id.uri(), &collection, &rkey)
        .await
        .map_err(space_error)?
        .is_some();
    let action = if exists {
        SpaceAction::Update
    } else {
        SpaceAction::Create
    };
    require_scope(
        &credentials,
        &did,
        &space_id,
        &SpaceRequest::Write {
            action,
            collection: collection.clone(),
        },
    )?;
    let write = if exists {
        SpaceWrite::Update {
            collection: collection.clone(),
            rkey: rkey.clone(),
            value: record,
            swap_cid: swap_record,
        }
    } else {
        SpaceWrite::Create {
            collection: collection.clone(),
            rkey: rkey.clone(),
            value: record,
        }
    };
    let commit = commit_space_writes(store, write_notices, &space_id, vec![write]).await?;
    let cid = commit.results[0].cid.clone().expect("put has a cid");
    Ok(Json(PutRecordOutput {
        uri: space_id.display_record_uri(&did, &collection, &rkey),
        cid,
        // `uri` and `cid` are what this method's lexicon declares; it has
        // no `commit`, and the reference answers without one.
        commit: None,
    }))
}
