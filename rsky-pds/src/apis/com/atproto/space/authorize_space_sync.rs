use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::NewSyncRegistration;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::get_space_credential::{issue_credential, Issued};
use crate::apis::com::atproto::space::host::{require_authority_active, space_is_deleted};
use crate::apis::com::atproto::space::{
    credential_expiry, format_expiry, internal_error, parse_space_uri, space_error,
};
use crate::apis::ApiError;
use crate::write_notices::WriteNotices;
use crate::SharedIdResolver;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::{
    AuthorizeSpaceSyncInput, AuthorizeSpaceSyncOutput, ConfirmRegistrationInput,
    ConfirmRegistrationOutput, SpaceSyncNotify,
};
use rsky_space::credential::{decode, Confirmation};
use rsky_space::space_id::SpaceId;
use std::time::Duration;

/// The lexicon's bound on a notify token and a challenge.
const MAX_TOKEN_LEN: usize = 512;
/// How long a syncer has to confirm a registration.
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(10);
/// More than a `{"challenge": ...}` answer needs.
const MAX_CONFIRM_RESPONSE: usize = 4 * 1024;

/// Authorize syncing a space (0016 beta, proposal §Authorizing space sync):
/// a credential bound to `credentialKey`, minted under the same policy as
/// `getSpaceCredential`'s, and the space's current revision. Unauthenticated:
/// the delegation token and client attestation are in the body. A deleted
/// space is `SpaceDeleted` whatever the request carries (§Space deletion);
/// a suspended authority's is `RepoTakendown` or `RepoDeactivated`.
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
    id_resolver: &State<SharedIdResolver>,
    write_notices: &State<WriteNotices>,
    account_manager: AccountManager,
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
    require_authority_active(&account_manager, &space_id).await?;
    // Settled before the delegation token is consumed, so a request that
    // names no usable key does not burn its single-use grant finding out.
    let binding = Confirmation::kid(&credential_key)
        .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
    if let Some(notify) = &notify {
        check_notify(notify)?;
    }
    let issued = issue_credential(
        &space_id,
        &binding,
        delegation_token,
        client_attestation,
        actor_store,
        blobstore_factory,
        id_resolver,
    )
    .await;
    let issued = match issued {
        Ok(issued) => issued,
        Err(error) => {
            // A syncer denied as it reauthorizes loses the registration it
            // reauthorized with (§Registering for notifications).
            if let (Some(notify), true) = (&notify, denies_access(&error)) {
                drop_registration(actor_store, blobstore_factory, &space_id, notify).await;
            }
            return Err(error);
        }
    };
    if let Some(notify) = notify {
        register(&space_id, &notify, &issued).await?;
        write_notices.syncers.heard_from(&notify.endpoint);
    }
    let space_rev = issued
        .space_store
        .latest_space_rev(&space_id.uri())
        .await
        .map_err(internal_error("could not read the space revision"))?;
    Ok(Json(AuthorizeSpaceSyncOutput {
        credential: issued.credential,
        space_rev,
    }))
}

/// Whether a refused authorization denies the syncer access, as opposed to
/// a request it could put right or a managing app that could not be asked
/// (`NotAuthorized`, undecided: the syncer retries).
fn denies_access(error: &ApiError) -> bool {
    match error {
        ApiError::BadRequest(name, _) => name == "SpaceNotFound",
        ApiError::UpstreamResponse(403, name, _) => name == "AppNotAuthorized",
        _ => false,
    }
}

/// Best effort: the refusal is the answer either way.
async fn drop_registration(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    space_id: &SpaceId,
    notify: &SpaceSyncNotify,
) {
    let authority = space_id.authority.clone();
    if let Ok(reader) = actor_store
        .read(authority.clone(), blobstore_factory.blobstore(authority))
        .await
    {
        let _ = reader
            .space
            .drop_sync_registration(&space_id.uri(), &notify.endpoint, &notify.token)
            .await
            .inspect_err(crate::syncer_notices::warn_store_fault);
    }
}

fn not_confirmed(reason: impl std::fmt::Display) -> ApiError {
    ApiError::BadRequest("RegistrationNotConfirmed".to_string(), reason.to_string())
}

/// A notify object the host can register: a token within the lexicon's
/// bound, and an endpoint the outbound transport may call.
fn check_notify(notify: &SpaceSyncNotify) -> Result<(), ApiError> {
    if notify.token.is_empty() || notify.token.len() > MAX_TOKEN_LEN {
        return Err(ApiError::InvalidRequest(
            "notify token must be 1 to 512 characters".to_string(),
        ));
    }
    crate::outbound::client()
        .checked(&confirm_url(&notify.endpoint))
        .map_err(|error| ApiError::InvalidRequest(format!("invalid notify endpoint: {error}")))?;
    Ok(())
}

fn confirm_url(endpoint: &str) -> String {
    format!(
        "{}/xrpc/com.atproto.space.confirmRegistration",
        endpoint.trim_end_matches('/')
    )
}

/// Register `notify` for the space until the credential `issued` expires
/// (proposal §Registering for notifications). The same endpoint and token
/// renew a registration; a new pair is first confirmed by the syncer echoing
/// a random challenge, and the request is refused if it does not, or if the
/// space has as many registrations as it takes.
async fn register(
    space_id: &SpaceId,
    notify: &SpaceSyncNotify,
    issued: &Issued,
) -> Result<(), ApiError> {
    let claims = decode(&issued.credential)
        .map_err(|error| ApiError::InvalidRequest(error.to_string()))?
        .claims;
    let space_uri = space_id.uri();
    let known = issued
        .space_store
        .sync_registration_exists(&space_uri, &notify.endpoint, &notify.token)
        .await
        .map_err(internal_error("could not read registrations"))?;
    if !known {
        confirm(space_id, notify).await?;
    }
    let registration = NewSyncRegistration {
        endpoint: notify.endpoint.clone(),
        token: notify.token.clone(),
        expires_at: format_expiry(&credential_expiry(claims.exp)?),
        jti: claims.jti,
        account: issued.account.clone(),
    };
    let registered = issued
        .space_store
        .put_sync_registration(&space_uri, registration)
        .await
        .map_err(space_error)?;
    if !registered {
        return Err(not_confirmed("the space has as many syncers as it takes"));
    }
    Ok(())
}

/// Ask the syncer to confirm a new registration: `confirmRegistration` with
/// the token, the space as the syncer named it, and a random challenge, which
/// it must echo.
async fn confirm(space_id: &SpaceId, notify: &SpaceSyncNotify) -> Result<(), ApiError> {
    let challenge = format!(
        "{}{}",
        rsky_common::get_random_str(),
        rsky_common::get_random_str()
    );
    let client = crate::outbound::client();
    let url = client
        .checked(&confirm_url(&notify.endpoint))
        .map_err(not_confirmed)?;
    let response = client
        .transport()
        .post(url)
        .timeout(CONFIRM_TIMEOUT)
        .json(&ConfirmRegistrationInput {
            space: space_id.display_uri(),
            token: notify.token.clone(),
            challenge: challenge.clone(),
        })
        .send()
        .await
        .map_err(not_confirmed)?;
    let (status, body) =
        rsky_identity::safe_fetch::SafeClient::read_bounded(response, MAX_CONFIRM_RESPONSE)
            .await
            .map_err(not_confirmed)?;
    if !status.is_success() {
        return Err(not_confirmed(format!("the endpoint answered {status}")));
    }
    let echoed = serde_json::from_slice::<ConfirmRegistrationOutput>(&body);
    if !echoed.is_ok_and(|echoed| echoed.challenge == challenge) {
        return Err(not_confirmed("the endpoint did not echo the challenge"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_definite_refusal_denies_access() {
        let not_found = ApiError::BadRequest("SpaceNotFound".to_string(), String::new());
        let app = ApiError::UpstreamResponse(403, "AppNotAuthorized".to_string(), String::new());
        // What a managing-app outage actually produces now; the predicate has
        // always let it through, but the fixture said 403 NotAuthorized.
        let undecided =
            ApiError::UpstreamResponse(502, "UpstreamFailure".to_string(), String::new());
        let bad_token = ApiError::BadRequest("InvalidRequest".to_string(), String::new());
        assert!(denies_access(&not_found));
        assert!(denies_access(&app));
        assert!(!denies_access(&undecided));
        assert!(!denies_access(&bad_token));
        assert!(!denies_access(&ApiError::RuntimeError));
    }
}
