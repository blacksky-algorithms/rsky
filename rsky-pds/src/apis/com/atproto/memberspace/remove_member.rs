use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::{index_membership, require_memberspace};
use crate::apis::com::atproto::space::publish::unpublish_members;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{parse_space_uri, require_manage, space_def_error};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::config::ServerConfig;
use crate::space_scope::ManageOp;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::memberspace::RemoveMemberInput;

/// Remove a member; they also leave the writer set (spec §memberspace).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.memberspace.removeMember",
    format = "json",
    data = "<body>"
)]
pub async fn memberspace_remove_member(
    body: Json<RemoveMemberInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    server_config: &State<ServerConfig>,
    account_manager: AccountManager,
) -> Result<(), ApiError> {
    let RemoveMemberInput { space, did: member } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    require_manage(&credentials, &did, &space_id, ManageOp::Update)?;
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
    reader
        .space
        .remove_member(&space_id.uri(), &member)
        .await
        .map_err(space_def_error)?;
    crate::apis::com::atproto::space::space_update::remove_writer_and_notify(
        &reader.space,
        &space_id,
        &member,
    )
    .await
    .map_err(space_def_error)?;
    unpublish_members(
        actor_store,
        blobstore_factory,
        server_config,
        &account_manager,
        &did,
        &space_id,
        std::slice::from_ref(&member),
    )
    .await?;
    index_membership(actor_store, blobstore_factory, &space_id, &member, false).await;
    Ok(())
}
