use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::get_space_credential::issue_credential;
use crate::apis::com::atproto::space::host::space_is_deleted;
use crate::apis::com::atproto::space::{internal_error, parse_space_uri};
use crate::apis::ApiError;
use crate::config::ServerConfig;
use crate::SharedIdResolver;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::{AuthorizeSpaceSyncInput, AuthorizeSpaceSyncOutput};
use rsky_space::credential::Confirmation;

/// Authorize syncing a space (0016 beta, proposal §Authorizing space sync):
/// a credential bound to `credentialKey`, minted under the same policy as
/// `getSpaceCredential`'s, and the space's current revision. Unauthenticated:
/// the delegation token and client attestation are in the body. A deleted
/// space is `SpaceDeleted` whatever the request carries (§Space deletion).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.authorizeSpaceSync",
    format = "json",
    data = "<body>"
)]
pub async fn space_authorize_space_sync(
    body: Json<AuthorizeSpaceSyncInput>,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    server_config: &State<ServerConfig>,
    id_resolver: &State<SharedIdResolver>,
) -> Result<Json<AuthorizeSpaceSyncOutput>, ApiError> {
    let AuthorizeSpaceSyncInput {
        space,
        credential_key,
        delegation_token,
        client_attestation,
        notify,
    } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    if space_is_deleted(actor_store, blobstore_factory, &space_id).await? {
        return Err(ApiError::BadRequest(
            "SpaceDeleted".to_string(),
            "the space has been deleted".to_string(),
        ));
    }
    // Settled before the delegation token is consumed, so a request that
    // names no usable key does not burn its single-use grant finding out.
    let binding = Confirmation::kid(&credential_key)
        .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
    if notify.is_some() {
        return Err(ApiError::InvalidRequest(
            "notify is not supported yet".to_string(),
        ));
    }
    let (credential, space_store) = issue_credential(
        &space_id,
        &binding,
        delegation_token,
        client_attestation,
        actor_store,
        blobstore_factory,
        server_config,
        id_resolver,
    )
    .await?;
    let space_rev = space_store
        .latest_space_rev(&space_id.uri())
        .await
        .map_err(internal_error("could not read the space revision"))?;
    Ok(Json(AuthorizeSpaceSyncOutput {
        credential,
        space_rev,
    }))
}
