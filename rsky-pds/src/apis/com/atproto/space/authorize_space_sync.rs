use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::SpaceStore;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::get_space_credential::issue_credential;
use crate::apis::com::atproto::space::host::{require_authority_active, space_is_deleted};
use crate::apis::com::atproto::space::{internal_error, parse_space_uri};
use crate::apis::ApiError;
use crate::config::ServerConfig;
use crate::SharedIdResolver;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::SpaceSyncNotify;
use rsky_lexicon::com::atproto::space::{AuthorizeSpaceSyncInput, AuthorizeSpaceSyncOutput};
use rsky_space::credential::{decode, Confirmation};
use rsky_space::space_id::SpaceId;
use serde_json::{json, Value};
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
    server_config: &State<ServerConfig>,
    id_resolver: &State<SharedIdResolver>,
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
        server_config,
        id_resolver,
    )
    .await;
    let (credential, space_store) = match issued {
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
        register(&space_store, &space_id, &notify, &credential).await?;
    }
    let space_rev = space_store
        .latest_space_rev(&space_id.uri())
        .await
        .map_err(internal_error("could not read the space revision"))?;
    Ok(Json(AuthorizeSpaceSyncOutput {
        credential,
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
            .inspect_err(crate::apis::com::atproto::space::space_update::warn_store_fault);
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

/// Register `notify` for the space until `credential` expires (proposal
/// §Registering for notifications). The same endpoint and token renew a
/// registration; a new pair is first confirmed by the syncer echoing a random
/// challenge, and the request is refused if it does not.
async fn register(
    space_store: &SpaceStore,
    space_id: &SpaceId,
    notify: &SpaceSyncNotify,
    credential: &str,
) -> Result<(), ApiError> {
    let claims = decode(credential)
        .map_err(|error| ApiError::InvalidRequest(error.to_string()))?
        .claims;
    let exp = claims.exp;
    let expires_at = chrono::DateTime::from_timestamp(exp as i64, 0)
        .ok_or(ApiError::RuntimeError)?
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let space_uri = space_id.uri();
    let known = space_store
        .sync_registration_exists(&space_uri, &notify.endpoint, &notify.token)
        .await
        .map_err(internal_error("could not read registrations"))?;
    if !known {
        confirm(space_id, notify).await?;
    }
    space_store
        .put_sync_registration(
            &space_uri,
            &notify.endpoint,
            &notify.token,
            &expires_at,
            &claims.jti,
        )
        .await
        .map_err(internal_error("could not store the registration"))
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
        .json(&json!({
            "space": space_id.display_uri(),
            "token": notify.token,
            "challenge": challenge,
        }))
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
    let echoed = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|body| body["challenge"].as_str().map(str::to_string));
    if echoed.as_deref() != Some(challenge.as_str()) {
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
