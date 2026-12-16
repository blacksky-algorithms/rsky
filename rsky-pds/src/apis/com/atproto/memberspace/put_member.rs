use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::{index_membership, require_memberspace};
use crate::apis::com::atproto::space::publish::publish_members;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{parse_space_uri, require_manage, space_def_error};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::rate_limits::{Caller, RateLimits, SPACE_WRITES, UPDATE_POINTS};
use crate::space_scope::ManageOp;
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::memberspace::PutMemberInput;

/// Add a member or replace their `read`/`write` access together (spec
/// §memberspace). Revoking write drops the member from the writer set.
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.memberspace.putMember",
    format = "json",
    data = "<body>"
)]
pub async fn memberspace_put_member(
    body: Json<PutMemberInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<(), ApiError> {
    let PutMemberInput {
        space,
        did: member,
        read,
        write,
    } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    limits
        .consume_all(&SPACE_WRITES, &did, UPDATE_POINTS, caller.bypass)
        .await?;
    require_manage(&credentials, &did, &space_id, ManageOp::Update)?;
    if !member.starts_with("did:") {
        return Err(ApiError::InvalidRequest(format!("invalid did: {member}")));
    }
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
        .put_member(&space_id.uri(), &member, read, write)
        .await
        .map_err(space_def_error)?;
    publish_members(
        actor_store,
        blobstore_factory,
        write_notices,
        &did,
        &space_id,
        &def.policy,
        &[(member.clone(), read, write)],
    )
    .await?;
    if !write {
        write_notices
            .syncers
            .remove_writer(&reader.space, &space_id, &member)
            .await
            .map_err(space_def_error)?;
    }
    index_membership(actor_store, blobstore_factory, &space_id, &member, true).await;
    Ok(())
}
