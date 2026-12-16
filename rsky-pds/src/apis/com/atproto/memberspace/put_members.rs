use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::oplog_window;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::{require_batch_size, require_member_did};
use crate::apis::com::atproto::space::publish::announce;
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
    for member in &members {
        require_member_did(&member.did)?;
    }
    let members: Vec<(String, bool, bool)> = members
        .into_iter()
        .map(|m| (m.did, m.read, m.write))
        .collect();
    let held = actor_store
        .transact_space(&did)
        .await
        .map_err(repo_not_found)?;
    let change = held
        .space
        .put_members(&space_id, members, oplog_window())
        .await
        .map_err(space_def_error)?;
    let store = held.space.clone();
    // Holds the account's write lock.
    drop(held);
    announce(
        actor_store,
        blobstore_factory,
        write_notices,
        &store,
        &space_id,
        change,
    )
    .await;
    Ok(())
}
