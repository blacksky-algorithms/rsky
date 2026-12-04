use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::{parse_space_uri, space_error};
use crate::apis::ApiError;
use crate::auth_verifier::bearer_token_from_req;
use crate::space_auth::verify_space_service_token;
use crate::SharedIdResolver;
use rocket::serde::json::Json;
use rocket::{Request, State};
use rsky_lexicon::com::atproto::space::NotifyCredentialRevokedInput;

pub const NOTIFY_CREDENTIAL_REVOKED_LXM: &str = "com.atproto.space.notifyCredentialRevoked";
/// The 0016 beta's name for the same notice.
pub const NOTIFY_CREDENTIALS_REVOKED_LXM: &str = "com.atproto.space.notifyCredentialsRevoked";

pub struct BearerToken(String);

#[rocket::async_trait]
impl<'r> rocket::request::FromRequest<'r> for BearerToken {
    type Error = ApiError;

    async fn from_request(req: &'r Request<'_>) -> rocket::request::Outcome<Self, Self::Error> {
        match bearer_token_from_req(req) {
            Ok(Some(token)) => rocket::request::Outcome::Success(BearerToken(token)),
            _ => {
                // The default catcher answers with the cached error; without
                // it a missing token would be reported as a 500.
                let error = ApiError::AuthRequiredError("missing bearer token".to_string());
                req.local_cache(|| Some(error.clone()));
                rocket::request::Outcome::Error((rocket::http::Status::Unauthorized, error))
            }
        }
    }
}

/// `com.atproto.space.notifyCredentialRevoked`: service auth from the space
/// authority, addressed to the repo DID, recording `jti`s a repo host must
/// now reject (spec §Access control).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.notifyCredentialRevoked",
    format = "json",
    data = "<body>"
)]
pub async fn space_notify_credential_revoked(
    body: Json<NotifyCredentialRevokedInput>,
    token: BearerToken,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: AccountManager,
    id_resolver: &State<SharedIdResolver>,
) -> Result<(), ApiError> {
    accept_revocation(
        body.into_inner(),
        token,
        actor_store,
        blobstore_factory,
        account_manager,
        id_resolver,
        NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .await
}

/// `com.atproto.space.notifyCredentialsRevoked`: the 0016 beta's name for
/// notifyCredentialRevoked, the same input with the token bound to its own
/// `lxm`.
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.notifyCredentialsRevoked",
    format = "json",
    data = "<body>"
)]
pub async fn space_notify_credentials_revoked(
    body: Json<NotifyCredentialRevokedInput>,
    token: BearerToken,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: AccountManager,
    id_resolver: &State<SharedIdResolver>,
) -> Result<(), ApiError> {
    accept_revocation(
        body.into_inner(),
        token,
        actor_store,
        blobstore_factory,
        account_manager,
        id_resolver,
        NOTIFY_CREDENTIALS_REVOKED_LXM,
    )
    .await
}

async fn accept_revocation(
    input: NotifyCredentialRevokedInput,
    token: BearerToken,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: AccountManager,
    id_resolver: &State<SharedIdResolver>,
    lxm: &str,
) -> Result<(), ApiError> {
    let NotifyCredentialRevokedInput { space, credentials } = input;
    let space_id = parse_space_uri(&space)?;
    if credentials.is_empty() || credentials.len() > 100 {
        return Err(ApiError::InvalidRequest(
            "credentials must hold 1 to 100 jtis".to_string(),
        ));
    }
    let claims =
        verify_space_service_token(actor_store, id_resolver, &token.0, lxm, &space_id.authority)
            .await?;
    if claims.iss != space_id.authority {
        return Err(ApiError::InvalidToken("Token is invalid".to_string()));
    }
    let repo_did = claims
        .aud
        .split('#')
        .next()
        .unwrap_or(&claims.aud)
        .to_string();
    if !actor_store.exists(&repo_did).await.unwrap_or(false) {
        return Err(ApiError::InvalidToken("Token is invalid".to_string()));
    }
    account_manager
        .add_revoked_space_credentials(&space_id.uri(), &credentials)
        .await
        .map_err(space_error)?;
    // An authority hosted here drops the registrations whose latest
    // authorization issued a revoked credential (0016 beta, §Registering for
    // notifications).
    let authority = space_id.authority.clone();
    if let Ok(reader) = actor_store
        .read(authority.clone(), blobstore_factory.blobstore(authority))
        .await
    {
        let _ = reader
            .space
            .drop_sync_registrations_for(&space_id.uri(), credentials)
            .await
            .inspect_err(crate::apis::com::atproto::space::space_update::warn_store_fault);
    }
    Ok(())
}
