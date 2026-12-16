use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::simplespace::adapters::merge_config;
use crate::apis::com::atproto::space::host::validate_policy;
use crate::apis::com::atproto::space::update_space::replace_policy;
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
#[allow(deprecated)]
use rsky_lexicon::com::atproto::simplespace::UpdateSpaceInput;

/// DEPRECATED: Update space config using old simplespace API. A field the
/// config leaves out keeps its value.
///
/// Supported indefinitely (legacy API)
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.simplespace.updateSpace",
    format = "json",
    data = "<body>"
)]
pub async fn simplespace_update_space(
    body: Json<UpdateSpaceInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
) -> Result<(), ApiError> {
    // Legacy API - supported indefinitely

    let UpdateSpaceInput { space, config } = body.into_inner();

    replace_policy(
        &space,
        |current| validate_policy(merge_config(current, &config)?),
        auth,
        actor_store,
        blobstore_factory,
        write_notices,
    )
    .await
}
