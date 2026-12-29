use crate::account_manager::AccountManager;
use crate::config::ServerConfig;
use crate::context::PDS_SERVICE_SIGNING_KEYPAIR;
use anyhow::Result;
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome};
use rocket::response::status;
use rocket::serde::json::Json;
use rocket::{Request, State};
use serde_json::{json, Value};

pub fn service_did_document(did: &str, public_url: &str, keypair: &secp256k1::Keypair) -> Value {
    let did_key = rsky_crypto::utils::encode_did_key(&keypair.public_key());
    let multibase = did_key.strip_prefix("did:key:").unwrap_or(&did_key);
    json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": did,
        "verificationMethod": [
            {
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multibase
            }
        ],
        "service": [
            {
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": public_url
            }
        ]
    })
}

#[rocket::get("/.well-known/did.json")]
pub fn well_known_did_doc(cfg: &State<ServerConfig>) -> Json<Value> {
    Json(service_did_document(
        &cfg.service.did,
        &cfg.service.public_url,
        &PDS_SERVICE_SIGNING_KEYPAIR,
    ))
}

pub struct HostHeader(pub String);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for HostHeader {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match req.headers().get_one("Host") {
            Some(h) => Outcome::Success(HostHeader(h.to_string())),
            None => Outcome::Forward(Status::InternalServerError),
        }
    }
}

#[rocket::get("/.well-known/atproto-did")]
pub async fn well_known(
    host: HostHeader,
    cfg: &State<ServerConfig>,
    account_manager: AccountManager,
) -> Result<String, status::Custom<String>> {
    let handle = host.0;
    let supported_handle = cfg
        .identity
        .service_handle_domains
        .iter()
        .any(|host| handle.ends_with(host.as_str()) || handle == host[1..]);
    if !supported_handle {
        return Err(status::Custom(
            Status::NotFound,
            "User not found".to_string(),
        ));
    }
    match account_manager.get_account(&handle, None).await {
        Ok(user) => {
            let did: Option<String> = match user {
                Some(user) => Some(user.did),
                None => None,
            };
            match did {
                None => Err(status::Custom(
                    Status::NotFound,
                    "User not found".to_string(),
                )),
                Some(did) => Ok(did),
            }
        }
        Err(_) => Err(status::Custom(
            Status::InternalServerError,
            "Internal Server Error".to_string(),
        )),
    }
}
