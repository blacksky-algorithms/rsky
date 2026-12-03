use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::host::{local_space_def, require_authority_active};
use crate::apis::com::atproto::space::{parse_space_uri, space_error};
use crate::apis::ApiError;
use crate::space_auth::SpaceCredentialAuth;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use rocket::serde::json::Json;
use rocket::State;
use serde_json::{json, Value};

/// The writer set (0016 beta, proposal §The sync boundary): each repo's
/// latest update after space revision `cursor`, oldest first, as a
/// `repoWrite` (its repo revision and commit `data`) or a `repoRemoved`, with
/// its space revision. `cursor` in the answer is the last entry's space
/// revision when the page is full. The alpha's listRepos leaves removed repos
/// out.
///
/// A writer recorded without a digest is reported with an all-zero `data`,
/// as listRepos does: the field is advisory, and a mismatch is a syncer's
/// reason to fetch the repo's head commit.
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.space.listWriters?<space>&<limit>&<cursor>")]
pub async fn space_list_writers(
    space: String,
    limit: Option<i64>,
    cursor: Option<String>,
    auth: SpaceCredentialAuth,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: AccountManager,
) -> Result<Json<Value>, ApiError> {
    let space_id = parse_space_uri(&space)?;
    if auth.space_uri != space_id.uri() {
        return Err(ApiError::InvalidToken("Token is invalid".to_string()));
    }
    require_authority_active(&account_manager, &space_id).await?;
    let limit = limit.unwrap_or(100).clamp(1, 1000) as usize;
    let (_, space_store, _) = local_space_def(actor_store, blobstore_factory, &space_id).await?;
    let rows = space_store
        .list_writer_feed(&space_id.uri(), limit, cursor)
        .await
        .map_err(space_error)?;
    let cursor = (rows.len() == limit)
        .then(|| rows.last().map(|row| row.writer.space_rev.clone()))
        .flatten();
    let repos: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let writer = row.writer;
            if row.removed {
                json!({
                    "$type": "com.atproto.space.defs#repoRemoved",
                    "repo": writer.did,
                    "spaceRev": writer.space_rev,
                })
            } else {
                let data = writer
                    .hash
                    .as_deref()
                    .and_then(|hash| hex::decode(hash).ok())
                    .unwrap_or_else(|| vec![0u8; 32]);
                json!({
                    "$type": "com.atproto.space.defs#repoWrite",
                    "repo": writer.did,
                    "repoRev": writer.rev,
                    "data": {"$bytes": STANDARD_NO_PAD.encode(data)},
                    "spaceRev": writer.space_rev,
                })
            }
        })
        .collect();
    let mut output = json!({ "repos": repos });
    if let Some(cursor) = cursor {
        output["cursor"] = json!(cursor);
    }
    Ok(Json(output))
}
