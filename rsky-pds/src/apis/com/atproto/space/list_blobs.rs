use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::{open_local_repo, parse_space_uri, space_read_error};
use crate::apis::ApiError;
use crate::space_auth::{authorize_space_read, is_space_user_or_admin, SpaceExportAuth};
use crate::space_scope::SpaceRequest;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::ListBlobsOutput;

const DEFAULT_LIMIT: i64 = 500;
const MAX_LIMIT: i64 = 1000;

/// The CIDs of blobs referenced by records in a repo's space, for a syncer
/// mirroring the repo's blobs (spec §Blobs).
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.space.listBlobs?<space>&<repo>&<limit>&<cursor>")]
#[allow(clippy::too_many_arguments)]
pub async fn space_list_blobs(
    space: String,
    repo: String,
    limit: Option<i64>,
    cursor: Option<String>,
    auth: SpaceExportAuth,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: AccountManager,
) -> Result<Json<ListBlobsOutput>, ApiError> {
    let SpaceExportAuth(auth) = auth;
    let space_id = parse_space_uri(&space)?;
    authorize_space_read(&auth, &space_id, &repo, &SpaceRequest::ReadSelf)?;
    let limit = limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let reader = open_local_repo(
        actor_store,
        blobstore_factory,
        &account_manager,
        &repo,
        is_space_user_or_admin(&auth, &repo),
    )
    .await?;
    // A space repo holding no commit yet lists empty, as the reference does:
    // its `listBlobs` asserts the caller's read and the account's
    // availability, then reads the blob rows, with no repo-state gate
    // (`packages/pds/src/api/com/atproto/space/listBlobs.ts`). A deleted repo
    // is still refused.
    //
    // `3775f0dd` made this change for `listRecords` and left `listBlobs`
    // alone, reasoning that a missing blob is already an error. That holds for
    // `getBlob`, which names one blob; this is a list, and an empty one is the
    // answer. Comail's certification run inventories a new space's blobs
    // before writing to it and stopped here.
    reader
        .space
        .readable_repo_state(&space_id.uri())
        .await
        .map_err(space_read_error)?;
    let page = reader
        .space
        .list_space_blobs(&space_id.uri(), cursor, limit as usize)
        .await
        .map_err(space_read_error)?;
    // The cursor follows the rows read, not the rows returned, so filtering
    // cannot make the next page skip anything.
    let cursor = (page.len() as i64 == limit)
        .then(|| page.last().cloned())
        .flatten();
    // A malformed ref names a blob that can never be fetched, so listing it
    // would only send a syncer after something that is not there. The write
    // path skips these for the same reason.
    let cids = page
        .into_iter()
        .filter(|cid| <lexicon_cid::Cid as std::str::FromStr>::from_str(cid).is_ok())
        .collect();
    Ok(Json(ListBlobsOutput { cursor, cids }))
}
