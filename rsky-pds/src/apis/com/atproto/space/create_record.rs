use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::SpaceWrite;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::publish::reject_managed_collections;
use crate::apis::com::atproto::space::{
    apply_space_writes, commit_meta, parse_space_uri, prepare_space_record,
    require_repo_matches_subject, valid_key_part,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::rate_limits::{Caller, RateLimits, CREATE_POINTS, SPACE_WRITES};
use crate::space_auth::session_permits;
use crate::space_scope::{SpaceAction, SpaceRequest};
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_common::tid::TID;
use rsky_lexicon::com::atproto::space::{CreateRecordInput, CreateRecordOutput};
use rsky_syntax::nsid::ensure_valid_nsid;

#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.createRecord",
    format = "json",
    data = "<body>"
)]
pub async fn space_create_record(
    body: Json<CreateRecordInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<Json<CreateRecordOutput>, ApiError> {
    let CreateRecordInput {
        space,
        repo,
        collection,
        rkey,
        validate,
        record,
    } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    limits
        .consume_all(&SPACE_WRITES, &did, CREATE_POINTS, caller.bypass)
        .await?;
    require_repo_matches_subject(&repo, &did)?;
    reject_managed_collections(&space_id, &did, &collection)?;
    if ensure_valid_nsid(&collection).is_err() {
        return Err(ApiError::InvalidRequest(format!(
            "invalid collection: {collection}"
        )));
    }
    let rkey = match rkey {
        Some(rkey) if valid_key_part(&rkey, 512) => rkey,
        Some(rkey) => return Err(ApiError::InvalidRequest(format!("invalid rkey: {rkey}"))),
        None => TID::next_str(None).map_err(|_| ApiError::RuntimeError)?,
    };
    let record = prepare_space_record(&collection, record, validate)?;
    if !session_permits(
        &credentials,
        &did,
        &space_id,
        &SpaceRequest::Write {
            action: SpaceAction::Create,
            collection: collection.clone(),
        },
    ) {
        return Err(ApiError::AuthRequiredError(
            "session does not cover this space".to_string(),
        ));
    }
    let commit = apply_space_writes(
        actor_store,
        blobstore_factory,
        write_notices,
        &did,
        &space_id,
        vec![SpaceWrite::Create {
            collection: collection.clone(),
            rkey: rkey.clone(),
            value: record,
        }],
    )
    .await?;
    let cid = commit.results[0].cid.clone().expect("create has a cid");
    Ok(Json(CreateRecordOutput {
        uri: space_id.display_record_uri(&did, &collection, &rkey),
        cid,
        commit: Some(commit_meta(&commit)),
    }))
}
