use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::space_error;
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpaceAllowTakendown;
use rocket::form::FromForm;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::{ListSpacesOutput, SpaceInfo};
use rsky_space::space_id::SpaceId;

/// `listSpaces` query. The filters' wire names are `spaceType` and `spaceDid`;
/// `type` and `did`, their names before the 2026-10-01 spaces alpha, are still
/// accepted. A field with more than one `name` matches any of them.
#[derive(FromForm)]
pub struct ListSpacesQuery {
    #[field(name = "spaceType")]
    #[field(name = "type")]
    pub space_type: Option<String>,
    #[field(name = "spaceDid")]
    #[field(name = "did")]
    pub did: Option<String>,
    pub limit: Option<i64>,
    pub cursor: Option<String>,
}

/// The spaces the caller holds a repo in. `spaceType` narrows to one space type;
/// each entry carries the viewer's relationship to the space, as clients that
/// do not follow up with `getSpace` need.
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.space.listSpaces?<query..>")]
pub async fn space_list_spaces(
    query: ListSpacesQuery,
    auth: AccessSpaceAllowTakendown,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
) -> Result<Json<ListSpacesOutput>, ApiError> {
    let ListSpacesQuery {
        space_type,
        did: authority,
        limit,
        cursor,
    } = query;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    if !crate::space_auth::session_permits_listing(
        &credentials,
        &did,
        space_type.as_deref(),
        authority.as_deref(),
    ) {
        return Err(ApiError::AuthRequiredError(
            "session does not cover listing these spaces".to_string(),
        ));
    }
    let limit = limit.unwrap_or(50).clamp(1, 100) as usize;
    let reader = actor_store
        .read(did.clone(), blobstore_factory.blobstore(did.clone()))
        .await
        .map_err(repo_not_found)?;
    let rows = reader
        .space
        .list_spaces(limit, cursor, space_type, authority)
        .await
        .map_err(space_error)?;
    let cursor = if rows.len() == limit {
        rows.last().map(|(uri, _, _)| uri.clone())
    } else {
        None
    };
    // Everything listed is a space the viewer holds a repo in, so `isMember`
    // is always true; `isOwner` distinguishes the ones the viewer anchors.
    // The authority is preferred from the row, with the URI as a fallback.
    let mut spaces = Vec::with_capacity(rows.len());
    for (uri, authority, created_at) in rows {
        let space_id = SpaceId::parse(&uri).ok();
        let is_owner = authority == did || space_id.as_ref().is_some_and(|s| s.authority == did);
        // The 0016 beta's spaceView: the viewer's repo in the space, if it
        // has one, and the space's revision for its authority.
        let repo = reader.space.repo_state(&uri).await.map_err(space_error)?;
        let space_rev = if is_owner {
            reader
                .space
                .latest_space_rev(&uri)
                .await
                .map_err(space_error)?
        } else {
            None
        };
        spaces.push(SpaceInfo {
            space: space_id.as_ref().map_or(uri.clone(), SpaceId::space_ref),
            repo_rev: repo.as_ref().map(|state| state.rev.clone()),
            data: repo.as_ref().map(|state| state.hash().to_vec()),
            space_rev,
            uri,
            is_owner,
            is_member: true,
            created_at,
        });
    }
    Ok(Json(ListSpacesOutput { cursor, spaces }))
}
