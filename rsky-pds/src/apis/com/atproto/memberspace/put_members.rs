use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::{
    index_membership, require_batch_size, require_memberspace,
};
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
use rsky_lexicon::com::atproto::memberspace::PutMembersInput;

/// Add members or replace their `read`/`write` access, all in one call (0016
/// beta; the alpha's putMember does one). The published member records
/// change in one commit, and a member whose write is revoked leaves the
/// writer set.
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.memberspace.putMembers",
    format = "json",
    data = "<body>"
)]
pub async fn memberspace_put_members(
    body: Json<PutMembersInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<(), ApiError> {
    let PutMembersInput { space, members } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    require_manage(&credentials, &did, &space_id, ManageOp::Update)?;
    require_batch_size(members.len())?;
    let points = UPDATE_POINTS * members.len() as u32;
    limits
        .consume_all(&SPACE_WRITES, &did, points, caller.bypass)
        .await?;
    if let Some(member) = members.iter().find(|m| !m.did.starts_with("did:")) {
        return Err(ApiError::InvalidRequest(format!(
            "invalid did: {}",
            member.did
        )));
    }
    let members: Vec<(String, bool, bool)> = members
        .into_iter()
        .map(|m| (m.did, m.read, m.write))
        .collect();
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
        .put_members(&space_id.uri(), members.clone())
        .await
        .map_err(space_def_error)?;
    publish_members(
        actor_store,
        blobstore_factory,
        write_notices,
        &did,
        &space_id,
        &def.policy,
        &members,
    )
    .await?;
    for (member, _, write) in &members {
        if !write {
            write_notices
                .syncers
                .remove_writer(&reader.space, &space_id, member)
                .await
                .map_err(space_def_error)?;
        }
        index_membership(actor_store, blobstore_factory, &space_id, member, true).await;
    }
    Ok(())
}
