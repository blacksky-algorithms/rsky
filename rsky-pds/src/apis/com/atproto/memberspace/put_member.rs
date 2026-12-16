use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::oplog_window;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::require_member_did;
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
    require_member_did(&member)?;
    let held = actor_store
        .transact_space(&did)
        .await
        .map_err(repo_not_found)?;
    let change = held
        .space
        .put_members(&space_id, vec![(member, read, write)], oplog_window())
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
