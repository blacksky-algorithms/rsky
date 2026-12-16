use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::host::local_space_def;
use crate::apis::com::atproto::space::publish::MANAGED_COLLECTIONS;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{
    parse_space_uri, require_repo_matches_subject, space_error,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::rate_limits::{Caller, RateLimits, DELETE_POINTS, SPACE_WRITES};
use crate::space_auth::session_permits;
use crate::space_scope::{SpaceAction, SpaceRequest};
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::ClearRecordsInput;

/// `com.atproto.space.clearRecords`: delete every record in the
/// authenticated account's space repo. The repo advances to its next rev with
/// the remaining records' digest and its oplog is emptied; in the space
/// authority's own repo the published policy/member records are kept (spec
/// §Repo lifecycle).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.clearRecords",
    format = "json",
    data = "<body>"
)]
pub async fn space_clear_records(
    body: Json<ClearRecordsInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ClearRecordsInput { space, repo } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    limits
        .consume_all(&SPACE_WRITES, &did, DELETE_POINTS, caller.bypass)
        .await?;
    require_repo_matches_subject(&repo, &did)?;
    if space_id.authority == did {
        // An authority's space must already exist (spec §Repo lifecycle).
        local_space_def(actor_store, blobstore_factory, &space_id).await?;
    }
    let transactor = actor_store
        .transact(did.clone(), blobstore_factory.blobstore(did.clone()))
        .await
        .map_err(repo_not_found)?;
    // In the authority's own repo the published policy and member records
    // are kept, and keeping them takes no grant.
    let keep: &[&str] = if did == space_id.authority {
        &MANAGED_COLLECTIONS
    } else {
        &[]
    };
    // Clearing deletes every other collection the repo holds: a session
    // needs a delete grant on each one (reference `clearRecords.ts`).
    let collections = transactor
        .space
        .list_collections(&space_id.uri())
        .await
        .map_err(space_error)?;
    for collection in collections {
        if keep.contains(&collection.as_str()) {
            continue;
        }
        if !session_permits(
            &credentials,
            &did,
            &space_id,
            &SpaceRequest::Write {
                action: SpaceAction::Delete,
                collection,
            },
        ) {
            return Err(ApiError::AuthRequiredError(
                "session does not cover clearing this repo".to_string(),
            ));
        }
    }
    let cleared = transactor
        .with_blob_work(transactor.space.clear_repo(&space_id, keep))
        .await
        .map_err(space_error)?;
    let own_space = transactor.space.clone();
    // The transactor holds the account's write lock.
    drop(transactor);
    if let Some(commit) = cleared {
        write_notices.tell(&own_space, &space_id, &commit).await;
    }
    Ok(Json(serde_json::json!({})))
}
