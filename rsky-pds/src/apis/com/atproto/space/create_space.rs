use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::oplog_window;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::host::{parse_policy, space_is_deleted};
use crate::apis::com::atproto::space::publish::announce;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{
    internal_error, require_manage, space_def_error, valid_key_part,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::space_scope::ManageOp;
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_common::tid::TID;
use rsky_lexicon::com::atproto::space::{CreateSpaceInput, CreateSpaceOutput};
use rsky_space::space_id::SpaceId;
use rsky_syntax::nsid::ensure_valid_nsid;

/// Create a space with a given policy: the caller becomes the authority.
/// Unknown policy `$type`s are rejected as `UnsupportedPolicy` (spec §Space
/// policy).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.createSpace",
    format = "json",
    data = "<body>"
)]
pub async fn space_create_space(
    body: Json<CreateSpaceInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
) -> Result<Json<CreateSpaceOutput>, ApiError> {
    let CreateSpaceInput {
        space_type,
        skey,
        policy,
    } = body.into_inner();
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    if ensure_valid_nsid(&space_type).is_err() {
        return Err(ApiError::InvalidRequest(format!(
            "invalid space type: {space_type}"
        )));
    }
    let policy = parse_policy(policy)?;
    let skey = match skey {
        Some(skey) if valid_key_part(&skey, 512) => skey,
        Some(skey) => return Err(ApiError::InvalidRequest(format!("invalid skey: {skey}"))),
        None => TID::next_str(None).map_err(internal_error("skey generation"))?,
    };
    let space = SpaceId::new(did.clone(), space_type, skey);
    require_manage(&credentials, &did, &space, ManageOp::Create)?;

    let transactor = actor_store
        .transact(did.clone(), blobstore_factory.blobstore(did))
        .await
        .map_err(repo_not_found)?;
    let store = transactor.space.clone();
    // Syncers its deletion did not get to hear of.
    if space_is_deleted(actor_store, blobstore_factory, &space).await? {
        write_notices
            .syncers
            .tell_deleted(&store, transactor.keypair, &space)
            .await;
    }
    let change = transactor
        .with_blob_work(store.create_space(&space, policy, oplog_window()))
        .await
        .map_err(space_def_error)?;
    // The transactor holds the account's write lock.
    drop(transactor);
    announce(
        actor_store,
        blobstore_factory,
        write_notices,
        &store,
        &space,
        change,
    )
    .await;
    // `com.atproto.space.createSpace` declares one output property, `space`,
    // in the reference lexicon and in our own copy of it. Answering an
    // undeclared `uri` alongside it broke a strict client that reads the
    // response with unknown fields disallowed, and that reads a pair of
    // space fields as a host it cannot place. The beta form is the one we
    // answer.
    Ok(Json(CreateSpaceOutput {
        uri: String::new(),
        space: space.space_ref(),
    }))
}
