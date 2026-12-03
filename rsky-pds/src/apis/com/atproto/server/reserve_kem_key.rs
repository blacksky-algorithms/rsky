use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::internal_error;
use crate::apis::ApiError;
use rocket::serde::json::Json;
use rocket::State;

#[derive(Debug, Deserialize, Serialize)]
pub struct ReserveKemKeyInput {
    pub did: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReserveKemKeyOutput {
    pub kem_key: String,
}

/// `com.atproto.server.reserveKemKey` (0016 beta): reserve the P-256 key a
/// migrating account's PLC operation names as its `#atproto_kem` key, the
/// counterpart of `reserveSigningKey`.
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.server.reserveKemKey",
    format = "json",
    data = "<body>"
)]
pub async fn reserve_kem_key(
    body: Json<ReserveKemKeyInput>,
    actor_store: &State<ActorStore>,
) -> Result<Json<ReserveKemKeyOutput>, ApiError> {
    let ReserveKemKeyInput { did } = body.into_inner();
    let kem_key = actor_store
        .reserve_kem_key(did.as_deref())
        .await
        .map_err(internal_error("KEM key reservation failed"))?;
    Ok(Json(ReserveKemKeyOutput { kem_key }))
}
