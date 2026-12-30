use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::MemberRow;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::require_memberspace;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{parse_space_uri, require_read_self, space_def_error};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpaceRead;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::memberspace::{ListMembersOutput, Member};

/// Read a memberspace's member page and the cursor to the next one.
///
/// Both `com.atproto.memberspace.listMembers` and the deprecated
/// `com.atproto.simplespace.listMembers` answer from here. They differ only in
/// the wire they build from these rows, so the gates and the paging live here
/// once rather than in each of them.
pub(crate) async fn member_page(
    space: String,
    limit: Option<i64>,
    cursor: Option<String>,
    auth: AccessSpaceRead,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
) -> Result<(Vec<MemberRow>, Option<String>), ApiError> {
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    require_read_self(&credentials, &did, &space_id)?;
    let limit = limit.unwrap_or(100).clamp(1, 1000) as usize;
    let reader = actor_store
        .read(did.clone(), blobstore_factory.blobstore(did.clone()))
        .await
        .map_err(repo_not_found)?;
    let def = reader
        .space
        .live_space_def(&space_id.uri())
        .await
        .map_err(space_def_error)?;
    require_memberspace(&def)?;
    let members = reader
        .space
        .list_members(&space_id.uri(), limit, cursor)
        .await
        .map_err(space_def_error)?;
    let cursor = if members.len() == limit {
        members.last().map(|row| row.did.clone())
    } else {
        None
    };
    // The authority is never listed: it reads and writes its own space
    // without being a member. A row for it is one `createSpace` seeded
    // before it stopped; skipped after the cursor is taken, so paging is
    // unchanged.
    let members = members
        .into_iter()
        .filter(|row| row.did != space_id.authority)
        .collect();
    Ok((members, cursor))
}

/// List a memberspace's members and their `read`/`write` access. A `read_self`
/// grant suffices -- this is a query, not a management procedure.
///
/// The answer carries the three properties
/// `com.atproto.memberspace.defs#member` declares and nothing more. The store
/// also keeps a `member_rev` and an `added_at` for each row; those belong to
/// the deprecated `simplespace` wire, which declares them, and are not
/// repeated here.
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.memberspace.listMembers?<space>&<limit>&<cursor>")]
pub async fn memberspace_list_members(
    space: String,
    limit: Option<i64>,
    cursor: Option<String>,
    auth: AccessSpaceRead,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
) -> Result<Json<ListMembersOutput>, ApiError> {
    let (members, cursor) =
        member_page(space, limit, cursor, auth, actor_store, blobstore_factory).await?;
    Ok(Json(ListMembersOutput {
        cursor,
        members: members
            .into_iter()
            .map(|row| Member {
                did: row.did,
                read: row.read,
                write: row.write,
            })
            .collect(),
    }))
}
