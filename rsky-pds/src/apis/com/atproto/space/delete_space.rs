use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{
    actor_keypair, parse_space_uri, queue_space_deleted_notifications, require_manage,
    resolve_space_host_endpoint, space_def_error,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::config::ServerConfig;
use crate::space_scope::ManageOp;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::DeleteSpaceInput;

/// Delete a space: stop minting credentials, flag local repos, and notify
/// registered syncers and writers' hosts best-effort (spec §Space deletion).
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
    server_config: &State<ServerConfig>,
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
    reader
        .space
        .live_space_def(&space_id.uri())
        .await
        .map_err(space_def_error)?;
    reader
        .space
        .flag_space_def_deleted(&space_id.uri())
        .await
        .map_err(space_def_error)?;
    // The authority's own repo goes, with its records (§Space deletion);
    // members' repos are flagged below and keep theirs.
    reader
        .space
        .delete_repo(&space_id.uri())
        .await
        .map_err(space_def_error)?;
    // Every syncer registered through authorizeSpaceSync, lapsed or not.
    crate::apis::com::atproto::space::space_update::notify_registered_syncers(
        &reader.space,
        &space_id,
        crate::apis::com::atproto::space::space_update::SpaceUpdate::SpaceDeleted,
    )
    .await;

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
    let mut remote_writers: Vec<String> = Vec::new();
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
                if let Err(error) = writer_reader.space.flag_repo_deleted(&space_id.uri()).await {
                    tracing::warn!(%error, did = %writer.did, "failed to flag writer repo");
                }
                if let Err(error) = writer_reader
                    .space
                    .clear_notify_registrations(&space_id.uri())
                    .await
                {
                    tracing::warn!(%error, did = %writer.did, "failed to clear writer's notify registrations");
                }
            }
        } else {
            remote_writers.push(writer.did);
        }
    }
    // `putMember` indexes a local member's enrollment on the member's own
    // store so `listSpaces` shows the space before their first write. That
    // index has to go with the space, or every local member keeps listing it,
    // and a member who never wrote has no repo row for the loop above to reach.
    let members = reader
        .space
        .list_members(&space_id.uri(), usize::MAX >> 1, None)
        .await
        .map_err(space_def_error)?;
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
    let keypair = actor_keypair(actor_store, &did).await?;
    let plc_url = server_config.identity.plc_url.clone();
    if !remote_writers.is_empty() {
        let authority = space_id.authority.clone();
        let space_uri = space_id.uri();
        actor_store.background_queue.add(async move {
            let mut writer_endpoints = Vec::new();
            for writer in remote_writers {
                match resolve_space_host_endpoint(&plc_url, &writer).await {
                    Ok(endpoint) => writer_endpoints.push(crate::actor_store::space::Subscriber {
                        endpoint,
                        service: Some(writer.clone()),
                    }),
                    Err(error) => {
                        tracing::debug!(%error, %writer, "could not resolve writer host")
                    }
                }
            }
            crate::apis::com::atproto::space::deliver_notifications(
                &keypair,
                &authority,
                &authority,
                crate::space_auth::NOTIFY_SPACE_DELETED_LXM,
                &writer_endpoints,
                &serde_json::json!({ "space": space_uri }),
            )
            .await;
            Ok(())
        });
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
