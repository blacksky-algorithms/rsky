use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{parse_space_uri, require_manage, space_def_error};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::space_scope::ManageOp;
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::DeleteSpaceInput;

/// Delete a space: stop minting credentials, delete the authority's own repo
/// in it, and notify registered syncers (0016 beta, §Space deletion).
/// Members' repo hosts are not notified, and members' repos are left alone:
/// their records are the members' own data, readable by no one else once the
/// space is gone (`space_auth` refuses credentials for a deleted space).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.deleteSpace",
    format = "json",
    data = "<body>"
)]
pub async fn space_delete_space(
    body: Json<DeleteSpaceInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
) -> Result<(), ApiError> {
    let DeleteSpaceInput { space } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    require_manage(&credentials, &did, &space_id, ManageOp::Delete)?;
    let transactor = actor_store
        .transact(did.clone(), blobstore_factory.blobstore(did.clone()))
        .await
        .map_err(repo_not_found)?;
    let own_space = transactor.space.clone();
    // A space that was never created is an error; one already deleted is not.
    // The tombstone exists so the authority can retry a delete whose reply it
    // lost, and `live_space_def` would refuse the retry with `SpaceDeleted` --
    // the answer the reference reserves for authorization requests against a
    // deleted space, not for the delete that made it. Matching
    // `policy.test.ts`, "accepts a repeated delete" / "refuses a space that
    // was never created".
    let existing = own_space
        .get_space_def(&space_id.uri())
        .await
        .map_err(space_def_error)?
        .ok_or_else(|| {
            space_def_error(
                crate::actor_store::space::SpaceStoreError::SpaceNotFound(space_id.uri()).into(),
            )
        })?;
    let keypair = transactor.keypair;
    // The deletion is one transaction, and a retry answers from the tombstone
    // alone: what follows is best-effort, or is done again by the retry.
    let members = if existing.deleted {
        Vec::new()
    } else {
        // The tombstone, and the authority's own repo with its records
        // (§Space deletion); members keep theirs.
        transactor
            .with_blob_work(own_space.delete_space(&space_id.uri()))
            .await
            .map_err(space_def_error)?
    };
    // The transactor holds the account's write lock.
    drop(transactor);
    write_notices
        .syncers
        .tell_deleted(&own_space, keypair, &space_id)
        .await;
    // `putMember` indexes a local member's enrollment on the member's own
    // store so `listSpaces` shows the space before their first write. That
    // index has to go with the space, or every local member keeps listing it.
    for member in members {
        if member == did || !actor_store.exists(&member).await.unwrap_or(false) {
            continue;
        }
        if let Ok(member_reader) = actor_store
            .read(member.clone(), blobstore_factory.blobstore(member.clone()))
            .await
        {
            if let Err(error) = member_reader.space.remove_joined(&space_id.uri()).await {
                tracing::warn!(%error, did = %member, "failed to clear member's enrollment");
            }
        }
    }
    Ok(())
}
