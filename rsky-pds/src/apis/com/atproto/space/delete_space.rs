use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{
    actor_keypair, parse_space_uri, queue_space_deleted_notifications, require_manage,
    space_def_error,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::space_scope::ManageOp;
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
) -> Result<(), ApiError> {
    let DeleteSpaceInput { space } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    require_manage(&credentials, &did, &space_id, ManageOp::Delete)?;
    let reader = actor_store
        .read(did.clone(), blobstore_factory.blobstore(did.clone()))
        .await
        .map_err(repo_not_found)?;
    // A space that was never created is an error; one already deleted is not.
    // The tombstone exists so the authority can retry a delete whose reply it
    // lost, and `live_space_def` would refuse the retry with `SpaceDeleted` --
    // the answer the reference reserves for authorization requests against a
    // deleted space, not for the delete that made it. Matching
    // `policy.test.ts`, "accepts a repeated delete" / "refuses a space that
    // was never created".
    let existing = reader
        .space
        .get_space_def(&space_id.uri())
        .await
        .map_err(space_def_error)?
        .ok_or_else(|| {
            space_def_error(
                crate::actor_store::space::SpaceStoreError::SpaceNotFound(space_id.uri()).into(),
            )
        })?;
    if existing.deleted {
        return Ok(());
    }
    // Everything that can fail is read before anything is deleted, and the
    // deletion itself is one transaction. A retry answers from the tombstone
    // alone, so nothing that could still fail may come after it: what follows
    // the transaction is best-effort or cannot fail.
    let now = rsky_common::now();
    let mut endpoints = reader
        .space
        .host_notify_endpoints(&space_id.uri(), &now)
        .await
        .map_err(space_def_error)?;
    let writers = reader
        .space
        .list_writers(&space_id.uri(), usize::MAX >> 1, None)
        .await
        .map_err(space_def_error)?;
    let members = reader
        .space
        .list_members(&space_id.uri(), usize::MAX >> 1, None)
        .await
        .map_err(space_def_error)?;
    let keypair = actor_keypair(actor_store, &did).await?;
    // The tombstone, and the authority's own repo with its records
    // (§Space deletion); members keep theirs.
    reader
        .space
        .delete_space(&space_id.uri())
        .await
        .map_err(space_def_error)?;
    // Every syncer registered through authorizeSpaceSync, lapsed or not.
    crate::apis::com::atproto::space::space_update::notify_registered_syncers(
        &reader.space,
        &space_id,
        crate::apis::com::atproto::space::space_update::SpaceUpdate::SpaceDeleted,
    )
    .await;

    // A local writer's repo stops telling the space's syncers of its writes;
    // its records stay the writer's.
    for writer in writers {
        if writer.did == did {
            continue;
        }
        if actor_store.exists(&writer.did).await.unwrap_or(false) {
            if let Ok(writer_reader) = actor_store
                .read(
                    writer.did.clone(),
                    blobstore_factory.blobstore(writer.did.clone()),
                )
                .await
            {
                if let Err(error) = writer_reader
                    .space
                    .clear_notify_registrations(&space_id.uri())
                    .await
                {
                    tracing::warn!(%error, did = %writer.did, "failed to clear writer's notify registrations");
                }
            }
        }
    }
    // `putMember` indexes a local member's enrollment on the member's own
    // store so `listSpaces` shows the space before their first write. That
    // index has to go with the space, or every local member keeps listing it,
    // and a member who never wrote has no repo row for the loop above to reach.
    for member in members {
        if member.did == did || !actor_store.exists(&member.did).await.unwrap_or(false) {
            continue;
        }
        if let Ok(member_reader) = actor_store
            .read(
                member.did.clone(),
                blobstore_factory.blobstore(member.did.clone()),
            )
            .await
        {
            if let Err(error) = member_reader.space.remove_joined(&space_id.uri()).await {
                tracing::warn!(%error, did = %member.did, "failed to clear member's enrollment");
            }
        }
    }
    // The registrations end with the space. `endpoints` above already holds
    // the syncers the deletion notice goes to, so clearing them here does not
    // keep it from them; best-effort, since the space is already deleted.
    if let Err(error) = reader
        .space
        .clear_notify_registrations(&space_id.uri())
        .await
    {
        tracing::warn!(%error, space = %space_id.uri(), "failed to clear notify registrations");
    }
    endpoints.sort_by(|a, b| a.endpoint.cmp(&b.endpoint));
    endpoints.dedup_by(|a, b| a.endpoint == b.endpoint);
    queue_space_deleted_notifications(
        actor_store,
        keypair,
        space_id.authority.clone(),
        space_id.uri(),
        endpoints,
    );
    Ok(())
}
