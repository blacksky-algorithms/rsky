use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::list_members::member_page;
use crate::apis::com::atproto::simplespace::adapters::member_row_to_old;
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpaceRead;
use rocket::serde::json::Json;
use rocket::State;
#[allow(deprecated)]
use rsky_lexicon::com::atproto::simplespace::ListMembersOutput;

/// DEPRECATED: List members using old simplespace API.
///
/// Note: Response strips read/write access info that new API returns.
///
/// Supported indefinitely (legacy API)
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.simplespace.listMembers?<space>&<limit>&<cursor>")]
pub async fn simplespace_list_members(
    space: String,
    limit: Option<i64>,
    cursor: Option<String>,
    auth: AccessSpaceRead,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
) -> Result<Json<ListMembersOutput>, ApiError> {
    // Legacy API - supported indefinitely.
    //
    // This reads the same member page as the beta route and builds the older
    // wire from it: `memberRev` and `addedAt`, and no `read`/`write`. It takes
    // the rows rather than the beta's answer because that answer carries only
    // what `com.atproto.memberspace.defs#member` declares, which is not where
    // these two fields live.
    let (members, cursor) =
        member_page(space, limit, cursor, auth, actor_store, blobstore_factory).await?;

    Ok(Json(ListMembersOutput {
        members: members.iter().map(member_row_to_old).collect(),
        cursor,
    }))
}
