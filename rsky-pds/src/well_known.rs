use crate::account_manager::AccountManager;
use crate::config::ServerConfig;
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
pub fn well_known_did_doc(cfg: &State<ServerConfig>) -> Option<Json<Value>> {
    let scan = cfg.blob_scan.as_ref()?;
    (cfg.service.did == format!("did:web:{}", cfg.service.hostname)).then(|| {
        Json(service_did_document(
            &cfg.service.did,
            &cfg.service.public_url,
            &scan.signing_key,
        ))
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::env_to_cfg;
    use rocket::local::asynchronous::Client;
    use secp256k1::{Keypair, Secp256k1, SecretKey};

    #[test]
    fn service_did_document_contains_atproto_multikey_and_pds_service() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[3u8; 32]).unwrap();
        let kp = Keypair::from_secret_key(&secp, &sk);
        let doc = service_did_document("did:web:pds.example", "https://pds.example", &kp);
        assert_eq!(doc["id"], "did:web:pds.example");
        assert_eq!(
            doc["verificationMethod"][0]["id"],
            "did:web:pds.example#atproto"
        );
        assert_eq!(doc["verificationMethod"][0]["type"], "Multikey");
        assert_eq!(
            doc["verificationMethod"][0]["controller"],
            "did:web:pds.example"
        );
        assert!(doc["verificationMethod"][0]["publicKeyMultibase"]
            .as_str()
            .unwrap()
            .starts_with('z'));
        assert_eq!(doc["service"][0]["id"], "#atproto_pds");
        assert_eq!(doc["service"][0]["type"], "AtprotoPersonalDataServer");
        assert_eq!(doc["service"][0]["serviceEndpoint"], "https://pds.example");
    }

    #[tokio::test]
    async fn well_known_did_doc_is_served_only_for_a_scanning_did_web_host() {
        let scanning = crate::blob_scan::config_from(crate::blob_scan::BlobScanEnv {
            enabled: Some("true".to_owned()),
            url: Some("https://scanner.test".to_owned()),
            did: Some("did:web:scanner.test".to_owned()),
            signing_key: Some("22".repeat(32)),
            quarantine_retention_days: Some("365".to_owned()),
            ..Default::default()
        })
        .unwrap();
        let get = |did: &str, blob_scan| {
            let mut cfg = env_to_cfg();
            cfg.service.did = did.to_owned();
            cfg.service.hostname = "pds.test".to_owned();
            cfg.service.public_url = "https://pds.test".to_owned();
            cfg.blob_scan = blob_scan;
            async move {
                let rocket = rocket::build()
                    .manage(cfg)
                    .mount("/", rocket::routes![well_known_did_doc]);
                let client = Client::tracked(rocket).await.unwrap();
                let res = client.get("/.well-known/did.json").dispatch().await;
                (res.status(), res.into_json::<Value>().await)
            }
        };
        assert_eq!(get("did:web:pds.test", None).await.0, Status::NotFound);
        assert_eq!(
            get("did:plc:pds", scanning.clone()).await.0,
            Status::NotFound
        );
        let (status, doc) = get("did:web:pds.test", scanning).await;
        assert_eq!(status, Status::Ok);
        let doc = doc.unwrap();
        assert_eq!(doc["id"], "did:web:pds.test");
        assert_eq!(doc["service"][0]["serviceEndpoint"], "https://pds.test");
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
