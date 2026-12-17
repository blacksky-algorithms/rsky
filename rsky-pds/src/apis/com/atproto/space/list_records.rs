use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::decode_record;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::{
    internal_error, open_local_repo, parse_space_uri, space_read_error,
};
use crate::apis::ApiError;
use crate::space_auth::{authorize_space_read, is_space_user_or_admin, SpaceReadAuth};
use crate::space_scope::SpaceRequest;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::{ListRecordsOutput, Record};

#[tracing::instrument(skip_all)]
#[rocket::get(
    "/xrpc/com.atproto.space.listRecords?<space>&<repo>&<collection>&<limit>&<cursor>&<excludeValues>"
)]
#[allow(clippy::too_many_arguments, non_snake_case)]
pub async fn space_list_records(
    space: String,
    repo: String,
    collection: Option<String>,
    limit: Option<i64>,
    cursor: Option<String>,
    excludeValues: Option<bool>,
    auth: SpaceReadAuth,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: AccountManager,
) -> Result<Json<ListRecordsOutput>, ApiError> {
    let space_id = parse_space_uri(&space)?;
    authorize_space_read(&auth, &space_id, &repo, &SpaceRequest::ReadSelf)?;
    let limit = limit.unwrap_or(50).clamp(1, 100) as usize;
    let exclude_values = excludeValues.unwrap_or(false);
    let reader = open_local_repo(
        actor_store,
        blobstore_factory,
        &account_manager,
        &repo,
        is_space_user_or_admin(&auth, &repo),
    )
    .await?;
    // A space repo holding no commit yet lists empty, as the reference does:
    // its `listRecords` reads `space_record` directly, with no repo-state
    // gate. Refusing here made every freshly created space answer
    // `RepoNotFound` to the first read of it, which is what a client does
    // before it writes anything. A deleted repo is still refused.
    reader
        .space
        .readable_repo_state(&space_id.uri())
        .await
        .map_err(space_read_error)?;
    let page = reader
        .space
        .list_records(&space_id.uri(), collection, limit, cursor, !exclude_values)
        .await
        .map_err(space_read_error)?;
    let last = page.records.last().filter(|_| page.has_more);
    let cursor = last.map(|row| format!("{}/{}", row.collection, row.rkey));
    let records = page
        .records
        .into_iter()
        .map(|row| {
            let value = if exclude_values {
                None
            } else {
                Some(
                    decode_record(&row.value)
                        .map_err(internal_error("stored record failed to decode"))?,
                )
            };
            Ok(Record {
                collection: row.collection,
                rkey: row.rkey,
                cid: row.cid,
                value,
            })
        })
        .collect::<Result<Vec<Record>, ApiError>>()?;
    Ok(Json(ListRecordsOutput { cursor, records }))
}
