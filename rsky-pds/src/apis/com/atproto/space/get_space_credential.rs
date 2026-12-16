use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::SpaceStore;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::host::{
    def_policy, local_space_def, require_authority_active, ActorJtiStore, FixedKeyResolver,
};
use crate::apis::com::atproto::space::parse_space_uri;
use crate::apis::ApiError;
use crate::outbound;
use crate::space_auth::{
    now_secs, refreshed_signing_did_key, resolve_signing_did_key, signer_is_unknown,
    verify_issuance_proof, ATPROTO_KEY_IDS,
};
use crate::SharedIdResolver;
use rocket::request::{FromRequest, Outcome, Request};
use rocket::serde::json::Json;
use rocket::State;
use rsky_common::get_random_str;
use rsky_lexicon::com::atproto::space::{GetSpaceCredentialInput, GetSpaceCredentialOutput};
use rsky_space::credential::{decode, verify_delegation_token, verify_signature, Confirmation};
use rsky_space::space_id::SpaceId;
use rsky_space_host::attestation::HttpMetadataFetcher;
use rsky_space_host::authority::Authority;
use rsky_space_host::error::HostError;
use rsky_space_host::signing::Signer;
use secp256k1::SecretKey;
use std::sync::LazyLock;

/// What the clients that ask for credentials publish, kept between requests.
static CLIENTS: LazyLock<HttpMetadataFetcher> =
    LazyLock::new(|| HttpMetadataFetcher::new(outbound::lookup_client().clone()));

/// The delegation token, when presented as this request's bearer credential,
/// and the thumbprint of the DPoP key, when the request carries a proof.
///
/// Two bindings are accepted. The proposal's is unauthenticated: the body names
/// a P-256 `did:key` (`credentialKey`, or `credentialKid` in the proposal's
/// prose) and the credential binds to it as `cnf.kid`. The earlier one binds to
/// the DPoP key as `cnf.jkt`, and that thumbprint comes from the verified
/// proof's own `jwk`, never from a request field. A proof, when sent, carries
/// no `ath` -- a delegation token is a grant, not a bound token -- and is
/// checked before the grant is consumed, so a caller with a bad proof does not
/// burn its single-use token finding out.
pub struct Issuance {
    /// Absent under a policy that requires no user assertion (e.g. a
    /// `memberspace` with `publicRead`).
    pub delegation_token: Option<String>,
    /// Absent when the request carries no DPoP proof.
    pub dpop_jkt: Option<String>,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Issuance {
    type Error = ApiError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        if req.headers().get_one("dpop").is_none() {
            // The proposal's unauthenticated request: everything is in the body.
            return Outcome::Success(Issuance {
                delegation_token: None,
                dpop_jkt: None,
            });
        }
        let dpop_jkt = match verify_issuance_proof(req).await {
            Ok(jkt) => Some(jkt),
            Err(error) => {
                tracing::debug!(%error, "credential issuance proof rejected");
                let error = ApiError::AuthRequiredError(format!("InvalidDpopProof: {error}"));
                req.local_cache(|| Some(error.clone()));
                return Outcome::Error((rocket::http::Status::Unauthorized, error));
            }
        };
        let delegation_token = crate::auth_verifier::bearer_token_from_req(req)
            .ok()
            .flatten();
        Outcome::Success(Issuance {
            delegation_token,
            dpop_jkt,
        })
    }
}

/// Exchange a delegation token (plus a client attestation when the space gates
/// on app identity) for a space credential (spec §Access control).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.getSpaceCredential",
    format = "json",
    data = "<body>"
)]
pub async fn space_get_space_credential(
    body: Json<GetSpaceCredentialInput>,
    issuance: Issuance,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    id_resolver: &State<SharedIdResolver>,
    account_manager: AccountManager,
) -> Result<Json<GetSpaceCredentialOutput>, ApiError> {
    let GetSpaceCredentialInput {
        space,
        credential_key,
        delegation_token: body_token,
        client_attestation,
    } = body.into_inner();
    let Issuance {
        delegation_token: bearer_token,
        dpop_jkt,
    } = issuance;
    // Settled before the delegation token is consumed, so a request that
    // names no usable key does not burn its single-use grant finding out. A
    // body key wins over a DPoP proof sent beside it.
    let binding = match (credential_key, dpop_jkt) {
        (Some(key), _) => {
            Confirmation::kid(&key).map_err(|error| ApiError::InvalidRequest(error.to_string()))?
        }
        (None, Some(jkt)) => Confirmation::jkt(jkt),
        (None, None) => {
            return Err(ApiError::InvalidRequest(
                "credentialKey is required without a DPoP proof".to_string(),
            ))
        }
    };
    let space_id = parse_space_uri(&space)?;
    // The body field wins over the bearer credential (spec §Requesting a
    // space credential); a `publicRead` space requires neither.
    let Issued { credential, .. } = issue_credential(
        &space_id,
        &binding,
        body_token.or(bearer_token),
        client_attestation,
        actor_store,
        blobstore_factory,
        id_resolver,
        &account_manager,
    )
    .await?;
    Ok(Json(GetSpaceCredentialOutput { credential }))
}

/// A credential [`issue_credential`] minted.
pub(crate) struct Issued {
    pub credential: String,
    /// Whose delegation it was issued on, if anyone's.
    pub account: Option<String>,
    /// The authority's.
    pub space_store: SpaceStore,
}

/// Mint a credential for `space_id`, bound to `binding`, once the delegation
/// token and client attestation satisfy the space's policy. Shared by
/// `getSpaceCredential` and the 0016 beta's `authorizeSpaceSync`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn issue_credential(
    space_id: &SpaceId,
    binding: &Confirmation,
    delegation_token: Option<String>,
    client_attestation: Option<String>,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    id_resolver: &State<SharedIdResolver>,
    account_manager: &AccountManager,
) -> Result<Issued, ApiError> {
    require_authority_active(account_manager, space_id).await?;
    // Checked before the space is looked for, so that a token that is no good
    // gets the same answer whether or not there is such a space.
    let (account, user_key) = match &delegation_token {
        Some(token) => Some(delegation_issuer(token, space_id, actor_store, id_resolver).await?),
        None => None,
    }
    .unzip();
    let (def, space_store, keypair) =
        local_space_def(actor_store, blobstore_factory, space_id).await?;

    let signer = Signer::from_secret(
        SecretKey::from_slice(&keypair.secret_bytes()).expect("actor key is a valid secret"),
    );
    let resolver = id_resolver.id_resolver.read().await.did.clone();
    let policy = def_policy(
        &def,
        &space_store,
        signer.clone(),
        &space_id.authority,
        &resolver,
    );
    let authority = Authority::new(space_id.clone(), signer);
    let credential = authority
        .get_space_credential(
            delegation_token.as_deref(),
            client_attestation.as_deref(),
            &policy,
            &FixedKeyResolver(user_key.unwrap_or_default()),
            &*CLIENTS,
            &ActorJtiStore(space_store.clone()),
            now_secs(),
            get_random_str(),
            binding,
        )
        .await
        .map_err(host_error)?;
    Ok(Issued {
        credential,
        account,
        space_store,
    })
}

/// The issuer of a delegation token for `space`, and the key it is signed with: the
/// issuer's `#atproto` key, read again past the cache when the one held did
/// not sign the token, as the user may have rotated it since.
async fn delegation_issuer(
    token: &str,
    space: &SpaceId,
    actor_store: &ActorStore,
    id_resolver: &SharedIdResolver,
) -> Result<(String, String), ApiError> {
    let decoded =
        decode(token).map_err(|error| host_error(HostError::Delegation(error.to_string())))?;
    let user = &decoded.claims.iss;
    let key = resolve_signing_did_key(actor_store, id_resolver, user, ATPROTO_KEY_IDS)
        .await
        .map_err(|error| {
            let reason = format!("could not resolve {user}: {error}");
            host_error(if signer_is_unknown(&error) {
                HostError::Delegation(reason)
            } else {
                HostError::Resolution(reason)
            })
        })?;
    let key = if verify_signature(&decoded, &key).is_ok() {
        key
    } else {
        refreshed_signing_did_key(actor_store, id_resolver, user, ATPROTO_KEY_IDS, &key)
            .await
            .unwrap_or(key)
    };
    verify_delegation_token(token, &space.uri(), &space.authority, &key, now_secs())
        .map_err(|error| host_error(HostError::Delegation(error.to_string())))?;
    Ok((user.clone(), key))
}

/// What a space host answers when its policy refuses a request, or could not
/// be asked, named as the 2026-10-29 reference and upstream `atproto-pds` name
/// it, so a client can act on the name:
///
/// - a user the policy does not admit is `400 SpaceNotFound`, in the words an
///   absent space gets, so the refusal discloses nothing about the space;
/// - an app `allowedApps` does not admit, attested or not, is
///   `403 AppNotAuthorized`;
/// - a presented attestation that does not verify is
///   `400 InvalidClientAttestation`;
/// - a managing app that could not be asked, or answered no decision, is
///   `502 UpstreamFailure`, as the reference names it (`access.test.ts`,
///   "fails with UpstreamFailure when the managing app errors or cannot be
///   resolved"): undecided rather than refused, so a syncer backs off and
///   retries instead of dropping the space. `403` said the opposite to any
///   client that had not read this comment -- it is the code for a settled
///   authorization decision;
/// - a fault of this host's own is a 500, logged here.
pub(crate) fn host_error(error: HostError) -> ApiError {
    match error {
        HostError::NotAuthorized => {
            ApiError::BadRequest("SpaceNotFound".to_string(), "Space not found".to_string())
        }
        HostError::ClientNotAuthorized | HostError::AttestationRequired => {
            ApiError::UpstreamResponse(
                403,
                "AppNotAuthorized".to_string(),
                "Application not authorized for this space".to_string(),
            )
        }
        HostError::Attestation(reason) => {
            ApiError::BadRequest("InvalidClientAttestation".to_string(), reason)
        }
        HostError::Delegation(reason) => {
            ApiError::BadRequest("InvalidDelegationToken".to_string(), reason)
        }
        HostError::ManagingApp(reason) | HostError::Resolution(reason) => {
            ApiError::UpstreamResponse(502, "UpstreamFailure".to_string(), reason)
        }
        error @ (HostError::Key(_)
        | HostError::Membership(_)
        | HostError::Store(_)
        | HostError::Space(_)) => {
            tracing::error!(%error, "space host fault");
            ApiError::RuntimeError
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_mint_is_named_for_the_client() {
        let named = |error| match host_error(error) {
            ApiError::BadRequest(name, _) => (400, name),
            ApiError::UpstreamResponse(status, name, _) => (status, name),
            other => (500, format!("{other:?}")),
        };
        assert_eq!(
            named(HostError::NotAuthorized),
            (400, "SpaceNotFound".to_string())
        );
        assert_eq!(
            named(HostError::AttestationRequired),
            (403, "AppNotAuthorized".to_string())
        );
        assert_eq!(
            named(HostError::Attestation("bad signature".to_string())),
            (400, "InvalidClientAttestation".to_string())
        );
        // A managing app that could not be asked is an upstream failure, not
        // an authorization decision. Both arms, since they share a mapping.
        assert_eq!(
            named(HostError::Resolution("no answer".to_string())),
            (502, "UpstreamFailure".to_string())
        );
        assert_eq!(
            named(HostError::ManagingApp("outage".to_string())),
            (502, "UpstreamFailure".to_string())
        );
        // Anything else is this host's fault, and says nothing of it.
        for fault in [
            HostError::Key("short".to_string()),
            HostError::Store("locked".to_string()),
        ] {
            assert_eq!(named(fault), (500, "RuntimeError".to_string()));
        }
    }
}
