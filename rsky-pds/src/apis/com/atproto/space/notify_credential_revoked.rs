use crate::account_manager::AccountManager;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::{parse_space_uri, space_error};
use crate::apis::ApiError;
use crate::rate_limits::NOTIFY_CREDENTIALS_REVOKED;
use crate::space_auth::{Recipient, ServiceToken};
use crate::syncer_notices::warn_store_fault;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::NotifyCredentialRevokedInput;

pub const NOTIFY_CREDENTIAL_REVOKED_LXM: &str = "com.atproto.space.notifyCredentialRevoked";
/// The 0016 beta's name for the same notice.
pub const NOTIFY_CREDENTIALS_REVOKED_LXM: &str = "com.atproto.space.notifyCredentialsRevoked";
/// How many credentials one notice may revoke.
const MAX_CREDENTIALS: usize = 100;
/// The longest `jti` kept.
const MAX_JTI_BYTES: usize = 128;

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
    token: ServiceToken<'_>,
    actor_store: &State<ActorStore>,
    account_manager: AccountManager,
) -> Result<(), ApiError> {
    accept_revocation(
        body.into_inner(),
        token,
        NOTIFY_CREDENTIAL_REVOKED_LXM,
        actor_store,
        account_manager,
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
    token: ServiceToken<'_>,
    actor_store: &State<ActorStore>,
    account_manager: AccountManager,
) -> Result<(), ApiError> {
    accept_revocation(
        body.into_inner(),
        token,
        NOTIFY_CREDENTIALS_REVOKED_LXM,
        actor_store,
        account_manager,
    )
    .await
}

async fn accept_revocation(
    input: NotifyCredentialRevokedInput,
    token: ServiceToken<'_>,
    lxm: &str,
    actor_store: &ActorStore,
    account_manager: AccountManager,
) -> Result<(), ApiError> {
    let NotifyCredentialRevokedInput { space, credentials } = input;
    let space_id = parse_space_uri(&space)?;
    if !(1..=MAX_CREDENTIALS).contains(&credentials.len()) {
        return Err(ApiError::InvalidRequest(format!(
            "credentials must hold 1 to {MAX_CREDENTIALS} jtis"
        )));
    }
    if credentials.iter().any(|jti| jti.len() > MAX_JTI_BYTES) {
        return Err(ApiError::InvalidRequest(format!(
            "a jti may not be longer than {MAX_JTI_BYTES} bytes"
        )));
    }
    let claims = token
        .verify(lxm, Recipient::RepoHost, &NOTIFY_CREDENTIALS_REVOKED)
        .await?;
    if claims.iss != space_id.authority {
        return Err(ApiError::Forbidden(
            "the revocation is not signed by the space's authority".to_string(),
        ));
    }
    account_manager
        .add_revoked_space_credentials(&space_id.uri(), &credentials)
        .await
        .map_err(space_error)?;
    // An authority hosted here drops the registrations whose latest
    // authorization issued a revoked credential (0016 beta, §Registering for
    // notifications).
    let dropped = async {
        if !actor_store.exists(&space_id.authority).await? {
            return Ok(());
        }
        let store = actor_store.read_space(&space_id.authority).await?;
        store
            .drop_sync_registrations_for(&space_id.uri(), credentials)
            .await
    };
    let _ = dropped.await.inspect_err(warn_store_fault);
    Ok(())
}
