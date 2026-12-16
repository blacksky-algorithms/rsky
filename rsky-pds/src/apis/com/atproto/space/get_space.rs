use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::simplespace::adapters::policy_to_config;
use crate::apis::com::atproto::space::host::{def_to_policy, local_space_def};
use crate::apis::com::atproto::space::{deleted_as_not_found, parse_space_uri, require_read_self};
use crate::apis::ApiError;
use crate::space_auth::SpaceReadAuth;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::GetSpaceOutput;

fn authority_only() -> ApiError {
    ApiError::AuthRequiredError("only the space authority may read its policy".to_string())
}

/// Describe a space anchored on a local account (space-host role). Accepts
/// the authority's own session with a `read_self` grant, or a space
/// credential (spec §XRPC API).
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.space.getSpace?<space>")]
pub async fn space_get_space(
    space: String,
    auth: SpaceReadAuth,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
) -> Result<Json<GetSpaceOutput>, ApiError> {
    let space_id = parse_space_uri(&space)?;
    match &auth {
        // Not admin-readable. The reference guards `getSpace` with an
        // OAuth-only verifier (`getSpace.ts`: "the policy is the authority's
        // own state, so a space credential does not reach it"), which leaves
        // admin out of the union entirely. Our guard is shared across the
        // space reads, so the same refusal is made here.
        SpaceReadAuth::Admin => {
            return Err(authority_only());
        }
        SpaceReadAuth::Credential(credential) => {
            if credential.space_uri != space_id.uri() {
                return Err(ApiError::InvalidToken("Token is invalid".to_string()));
            }
            // The alpha let a credential read the configuration. The beta
            // publishes what readers may know of it in the space.
            if credential.signed {
                return Err(authority_only());
            }
        }
        SpaceReadAuth::Session { did, credentials } => {
            // The policy is the authority's own state, not for other accounts
            // on this host (reference `getSpace.ts`: `assertSpaceAuthority`).
            require_read_self(credentials, did, &space_id)?;
        }
    }
    let (def, _, _) = local_space_def(actor_store, blobstore_factory, &space_id)
        .await
        .map_err(deleted_as_not_found)?;
    let policy = def_to_policy(&def);
    // `new` also sets `uri`, for clients of the spaces specification before
    // the field was renamed `space`; see `GetSpaceOutput::uri`. The legacy
    // `config` is for simplespace clients; see `GetSpaceOutput::config`.
    let config = policy_to_config(&policy);
    Ok(Json(
        GetSpaceOutput::new(space_id.display_uri(), policy).with_legacy_config(config),
    ))
}
