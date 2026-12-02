use crate::account_manager::helpers::account::AvailabilityFlags;
use crate::account_manager::AccountManager;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::server::PDS_PLC_ROTATION_KEYPAIR;
use crate::apis::ApiError;
use crate::auth_verifier::scope::{NoScopeRequired, Scoped};
use crate::config::ServerConfig;
use crate::kem::{kem_did_key, KEM_KEY_ID};
use rocket::serde::json::Json;
use rocket::State;
use rsky_crypto::utils::encode_did_key;
use rsky_lexicon::com::atproto::identity::GetRecommendedDidCredentialsResponse;
use serde_json::json;

#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.identity.getRecommendedDidCredentials")]
pub async fn get_recommended_did_credentials(
    auth: Scoped<NoScopeRequired>,
    cfg: &State<ServerConfig>,
    actor_store: &State<ActorStore>,
    account_manager: AccountManager,
) -> Result<Json<GetRecommendedDidCredentialsResponse>, ApiError> {
    let requester = auth.did().await?;
    let availability_flags = AvailabilityFlags {
        include_taken_down: Some(true),
        include_deactivated: Some(true),
    };
    let account = account_manager
        .get_account(&requester, Some(availability_flags))
        .await?
        .expect("Account not found despite valid access");

    let mut also_known_as = Vec::new();
    match account.handle {
        None => {}
        Some(res) => {
            also_known_as.push("at://".to_string() + res.as_str());
        }
    }

    let signing_key = match actor_store.keypair(&requester).await {
        Ok(keypair) => encode_did_key(&keypair.public_key()),
        Err(error) => {
            tracing::error!("Failed to load signing key for {requester}\n{error}");
            return Err(ApiError::RuntimeError);
        }
    };
    let mut verification_methods = json!({
        "atproto": signing_key
    });
    if let Some(kem_key) = actor_store.kem_key(&requester).await? {
        verification_methods[KEM_KEY_ID] = json!(kem_did_key(&kem_key)?);
    }

    let rotation_key = encode_did_key(&PDS_PLC_ROTATION_KEYPAIR.public_key());
    let rotation_keys = vec![rotation_key];

    let services = json!({
        "atproto_pds": {
            "type": "AtprotoPersonalDataServer",
            "endpoint": cfg.service.public_url
        }
    });
    let response = GetRecommendedDidCredentialsResponse {
        also_known_as,
        verification_methods,
        rotation_keys,
        services,
    };
    Ok(Json(response))
}
