use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::Subscriber;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::host::{local_space_def, require_authority_active};
use crate::apis::com::atproto::space::{
    credential_expiry, format_expiry, parse_space_uri, space_error,
};
use crate::apis::ApiError;
use crate::space_auth::SpaceCredentialAuth;
use crate::write_notices::WriteNotices;
use crate::SharedIdResolver;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::{RegisterNotifyInput, RegisterNotifyOutput};
use rsky_space_host::keys::service_endpoint_from_doc;
use rsky_space_host::managing_app::split_service_id;

/// The entry of its DID document a syncer is called at, unless its `service`
/// names another.
const SYNCER_SERVICE: &str = "atproto_space_syncer";

/// Register a syncer for the writes to a space and for its deletion, until
/// the credential it presents expires: the alpha's method, in place of which
/// the 0016 beta has `authorizeSpaceSync`. The syncer names itself with
/// `service`, whose DID document says where it is called, and which each
/// notice is addressed to. An `endpoint` beside it is not used, and one
/// without it is refused.
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.registerNotify",
    format = "json",
    data = "<body>"
)]
pub async fn space_register_notify(
    body: Json<RegisterNotifyInput>,
    auth: SpaceCredentialAuth,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    id_resolver: &State<SharedIdResolver>,
    write_notices: &State<WriteNotices>,
    account_manager: AccountManager,
) -> Result<Json<RegisterNotifyOutput>, ApiError> {
    let RegisterNotifyInput {
        space,
        service,
        repo,
        ..
    } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    if auth.space_uri != space_id.uri() {
        return Err(ApiError::InvalidToken("Token is invalid".to_string()));
    }
    if repo.is_some() {
        return Err(ApiError::InvalidRequest(
            "a syncer registers for the whole space, not for one repo".to_string(),
        ));
    }
    let service = service
        .ok_or_else(|| ApiError::InvalidRequest("registerNotify requires a service".to_string()))?;
    require_authority_active(&account_manager, &space_id).await?;
    let (_, space_store, _) = local_space_def(actor_store, blobstore_factory, &space_id).await?;
    let endpoint = endpoint_of(&service, id_resolver)
        .await
        .map_err(|error| ApiError::InvalidRequest(format!("cannot call {service}: {error}")))?;
    let expires_at = credential_expiry(auth.exp)?;
    let subscriber = Subscriber { endpoint, service };
    let endpoint = subscriber.endpoint.clone();
    let registered = space_store
        .put_subscriber(&space_id.uri(), subscriber, &format_expiry(&expires_at))
        .await
        .map_err(space_error)?;
    if !registered {
        return Err(ApiError::InvalidRequest(
            "the space has as many syncers as it takes, or another is registered at this endpoint"
                .to_string(),
        ));
    }
    write_notices.syncers.heard_from(&endpoint);
    Ok(Json(RegisterNotifyOutput { expires_at }))
}

/// Where the syncer that names itself `service` is called.
async fn endpoint_of(
    service: &str,
    id_resolver: &State<SharedIdResolver>,
) -> anyhow::Result<String> {
    let (did, fragment) = split_service_id(service)?;
    let resolver = id_resolver.id_resolver.read().await.did.clone();
    let doc = resolver.ensure_resolve(&did.to_string(), None).await?;
    let endpoint = service_endpoint_from_doc(&doc, fragment.unwrap_or(SYNCER_SERVICE))?;
    crate::outbound::client().checked(&endpoint)?;
    Ok(endpoint)
}
