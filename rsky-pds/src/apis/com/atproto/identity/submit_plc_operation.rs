use crate::account_manager::helpers::account::AvailabilityFlags;
use crate::account_manager::AccountManager;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::server::PDS_PLC_ROTATION_KEYPAIR;
use crate::apis::ApiError;
use crate::auth_verifier::scope::{IdentityFull, Scoped};
use crate::auth_verifier::AccessStandard;
use crate::config::ServerConfig;
use crate::kem::{kem_did_key, KEM_KEY_ID};
use crate::plc::types::{OpOrTombstone, Operation};
use crate::spaces_migration::{MigrationConfig, MigrationState};
use crate::{plc, SharedIdResolver, SharedSequencer};
use rocket::serde::json::Json;
use rocket::State;
use rsky_crypto::utils::encode_did_key;
use rsky_lexicon::com::atproto::identity::SubmitPlcOperationRequest;

fn incorrect_kem_key(message: &str) -> ApiError {
    ApiError::BadRequest("IncorrectKemKey".to_string(), message.to_string())
}

/// What an operation's `atproto_kem` entry means for the key this server holds for the account.
#[derive(Debug, PartialEq, Eq)]
enum KemKeyCheck {
    Accept,
    Reject(&'static str),
    /// The operation omits the key, which only matters if it would drop a published one.
    AcceptUnlessPublished,
}

fn check_kem_key(op_key: Option<&str>, our_key: Option<&str>, complete: bool) -> KemKeyCheck {
    match (op_key, our_key) {
        (op_key, our_key) if op_key == our_key => KemKeyCheck::Accept,
        (Some(_), _) => KemKeyCheck::Reject("Incorrect KEM key"),
        (None, _) if complete => KemKeyCheck::Reject("Operation would remove the KEM key"),
        (None, _) => KemKeyCheck::AcceptUnlessPublished,
    }
}

/// Syncers check this server's answers against the key in the DID document, so an operation
/// must not drop or replace the one this server holds.
async fn ensure_kem_key_kept(
    did: &str,
    op: &Operation,
    actor_store: &ActorStore,
    plc_url: &str,
    migration: &MigrationConfig,
) -> Result<(), ApiError> {
    let our_key = match actor_store.kem_key(did).await? {
        Some(key) => Some(kem_did_key(&key)?),
        None => None,
    };
    let op_key = op.verification_methods.get(KEM_KEY_ID);
    let complete = migration.state == MigrationState::Complete;
    match check_kem_key(op_key.map(String::as_str), our_key.as_deref(), complete) {
        KemKeyCheck::Accept => Ok(()),
        KemKeyCheck::Reject(message) => Err(incorrect_kem_key(message)),
        KemKeyCheck::AcceptUnlessPublished => {
            let directory = plc::Client::new(plc_url.to_string());
            let current = directory.get_document_data(&did.to_string()).await?;
            if current.verification_methods.get(KEM_KEY_ID) == our_key.as_ref() {
                return Err(incorrect_kem_key("Operation would remove the KEM key"));
            }
            Ok(())
        }
    }
}

#[tracing::instrument(skip_all)]
async fn validate_plc_request(
    did: &str,
    op: &Operation,
    public_endpoint: &str,
    actor_store: &ActorStore,
    account_manager: &AccountManager,
) -> Result<(), ApiError> {
    let public_rotation_key = encode_did_key(&PDS_PLC_ROTATION_KEYPAIR.public_key());
    if !op.rotation_keys.contains(&public_rotation_key) {
        return Err(ApiError::InvalidRequest(
            "Rotation keys do not include server's rotation key".to_string(),
        ));
    }

    let public_signing_key = match actor_store.keypair(did).await {
        Ok(keypair) => encode_did_key(&keypair.public_key()),
        Err(error) => {
            tracing::error!("Failed to load signing key for {did}\n{error}");
            return Err(ApiError::RuntimeError);
        }
    };
    match op.verification_methods.get("atproto") {
        None => {
            return Err(ApiError::InvalidRequest(
                "Incorrect signing key".to_string(),
            ))
        }
        Some(res) => {
            if res.clone() != public_signing_key {
                return Err(ApiError::InvalidRequest(
                    "Incorrect signing key".to_string(),
                ));
            }
        }
    }

    let services = op.services.get("atproto_pds");
    match services {
        None => return Err(ApiError::InvalidRequest("Missing atproto_pds".to_string())),
        Some(res) => {
            if res.r#type != "AtprotoPersonalDataServer" {
                return Err(ApiError::InvalidRequest(
                    "Incorrect type on atproto_pds service".to_string(),
                ));
            }
            if res.endpoint != *public_endpoint {
                return Err(ApiError::InvalidRequest(
                    "Incorrect endpoint on atproto_pds service".to_string(),
                ));
            }
        }
    }

    let account = match account_manager
        .get_account(
            did,
            Some(AvailabilityFlags {
                include_deactivated: Some(true),
                include_taken_down: None,
            }),
        )
        .await
    {
        Ok(res) => match res {
            None => {
                tracing::error!("Unable to find account with valid token");
                return Err(ApiError::RuntimeError);
            }
            Some(actor_account) => actor_account,
        },
        Err(error) => {
            tracing::error!("Error looking up account\n{error}");
            return Err(ApiError::RuntimeError);
        }
    };
    if let Some(handle) = account.handle {
        let op_handle = match op.also_known_as.first() {
            None => {
                return Err(ApiError::InvalidRequest(
                    "No handle provided in operation".to_string(),
                ))
            }
            Some(handle) => handle.clone(),
        };

        if op_handle != format!("at://{handle}") {
            return Err(ApiError::InvalidRequest(
                "Incorrect handle in alsoKnownAs".to_string(),
            ));
        }
    }

    Ok(())
}

#[tracing::instrument(skip_all)]
async fn do_plc_operation(plc_url: &str, did: &str, op: Operation) -> Result<(), ApiError> {
    let plc_client = plc::Client::new(plc_url.to_string());
    match plc_client
        .send_operation(&did.to_string(), &OpOrTombstone::Operation(op))
        .await
    {
        Ok(_res) => {
            tracing::info!("Successfully sent PLC Update Operation");
            Ok(())
        }
        Err(error) => {
            tracing::error!("Failed to update did:plc\n{error}");
            Err(ApiError::RuntimeError)
        }
    }
}

#[tracing::instrument(skip_all)]
fn validate_operation_body(request: SubmitPlcOperationRequest) -> Result<Operation, ApiError> {
    match serde_json::from_value::<Operation>(request.operation) {
        Ok(op) => {
            tracing::debug!("Sucessfully parsed operation body");
            Ok(op)
        }
        Err(error) => {
            tracing::error!("Error parsing operation body\n{error}");
            Err(ApiError::InvalidRequest("Invalid operation".to_string()))
        }
    }
}

#[rocket::post(
    "/xrpc/com.atproto.identity.submitPlcOperation",
    format = "json",
    data = "<body>"
)]
#[tracing::instrument(skip_all)]
#[allow(clippy::too_many_arguments)]
pub async fn submit_plc_operation(
    body: Json<SubmitPlcOperationRequest>,
    // `AccessStandard` (its pre-existing tier, app passwords included) named
    // explicitly since it differs from the guard's default `Base`.
    auth: Scoped<IdentityFull, AccessStandard>,
    sequencer: &State<SharedSequencer>,
    id_resolver: &State<SharedIdResolver>,
    server_config: &State<ServerConfig>,
    actor_store: &State<ActorStore>,
    migration: &State<MigrationConfig>,
    account_manager: AccountManager,
) -> Result<(), ApiError> {
    let did = auth.did().await?;

    //Validate and transform request
    let op = validate_operation_body(body.into_inner())?;

    //Validate PLC Operation is valid
    validate_plc_request(
        did.as_str(),
        &op,
        server_config.service.public_url.as_str(),
        actor_store,
        &account_manager,
    )
    .await?;

    let plc_url = server_config.identity.plc_url.as_str();
    ensure_kem_key_kept(&did, &op, actor_store, plc_url, migration).await?;

    //Send PLC Operation to PLC Service
    do_plc_operation(plc_url, did.as_str(), op).await?;

    //Update Sequencer
    let mut seq_lock = sequencer.sequencer.write().await;
    seq_lock.sequence_identity_evt(did.clone(), None).await?;

    //Refresh DID after PLC update
    let id_lock = id_resolver.id_resolver.write().await;
    if let Err(error) = id_lock.did.ensure_resolve(&did, None).await {
        tracing::error!("Failed to fresh did after plc update\n{error}")
    };

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plc::test_support::MockPlc;
    use secp256k1::{Keypair, Secp256k1, SecretKey};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::time::Duration;

    const DID: &str = "did:plc:alice";

    fn op(kem_key: Option<&str>) -> Operation {
        let mut verification_methods =
            BTreeMap::from([("atproto".to_string(), "did:key:zSig".to_string())]);
        if let Some(kem_key) = kem_key {
            verification_methods.insert(KEM_KEY_ID.to_string(), kem_key.to_string());
        }
        Operation {
            r#type: "plc_operation".to_string(),
            rotation_keys: vec![],
            verification_methods,
            also_known_as: vec![],
            services: BTreeMap::new(),
            prev: None,
            sig: None,
        }
    }

    fn migration(state: MigrationState) -> MigrationConfig {
        MigrationConfig {
            state,
            publish_interval: Duration::ZERO,
        }
    }

    async fn store() -> (tempfile::TempDir, ActorStore) {
        let dir = tempfile::tempdir().unwrap();
        let lifecycle =
            crate::lifecycle::LifecycleStore::open(dir.path().join("rsky/lifecycle.sqlite"))
                .await
                .unwrap();
        let store = ActorStore::new(
            &crate::config::ActorStoreConfig {
                directory: dir.path().join("actors").to_str().unwrap().to_string(),
                cache_size: 10,
            },
            crate::background::BackgroundQueue::default(),
            lifecycle,
        );
        let secret = SecretKey::from_slice(&[0x44; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&Secp256k1::new(), &secret);
        store.create(DID, &keypair).await.unwrap();
        (dir, store)
    }

    fn refusal(result: Result<(), ApiError>) -> String {
        format!("{:?}", result.unwrap_err())
    }

    #[test]
    fn an_operation_must_keep_the_key_this_server_holds() {
        use KemKeyCheck::{Accept, AcceptUnlessPublished, Reject};
        let (ours, other) = (Some("did:key:zKem"), Some("did:key:zOther"));
        for complete in [false, true] {
            assert_eq!(check_kem_key(ours, ours, complete), Accept);
            assert_eq!(check_kem_key(None, None, complete), Accept);
            assert_eq!(
                check_kem_key(other, ours, complete),
                Reject("Incorrect KEM key")
            );
            assert_eq!(
                check_kem_key(other, None, complete),
                Reject("Incorrect KEM key")
            );
        }
        assert_eq!(check_kem_key(None, ours, false), AcceptUnlessPublished);
        assert_eq!(
            check_kem_key(None, ours, true),
            Reject("Operation would remove the KEM key")
        );
    }

    #[tokio::test]
    async fn an_operation_naming_another_key_is_refused() {
        let (_dir, store) = store().await;
        let disabled = migration(MigrationState::Disabled);
        let omits = op(None);
        let keyless = ensure_kem_key_kept(DID, &omits, &store, "http://unused", &disabled);
        assert!(keyless.await.is_ok());

        let ours = kem_did_key(&store.ensure_kem_key(DID).await.unwrap()).unwrap();
        let (keeps, replaces) = (op(Some(&ours)), op(Some("did:key:zOther")));

        let kept = ensure_kem_key_kept(DID, &keeps, &store, "http://unused", &disabled);
        assert!(kept.await.is_ok());

        let refused = ensure_kem_key_kept(DID, &replaces, &store, "http://unused", &disabled);
        assert_eq!(
            refusal(refused.await),
            "BadRequest(\"IncorrectKemKey\", \"Incorrect KEM key\")"
        );

        let complete = migration(MigrationState::Complete);
        let refused = ensure_kem_key_kept(DID, &omits, &store, "http://unused", &complete);
        assert_eq!(
            refusal(refused.await),
            "BadRequest(\"IncorrectKemKey\", \"Operation would remove the KEM key\")"
        );
    }

    #[tokio::test]
    async fn an_operation_omitting_the_key_is_refused_only_if_it_is_published() {
        let (_dir, store) = store().await;
        let disabled = migration(MigrationState::Disabled);
        let ours = kem_did_key(&store.ensure_kem_key(DID).await.unwrap()).unwrap();
        let plc = MockPlc::start("did:key:zRotation", BTreeMap::new());
        let omits = op(None);

        let unpublished = ensure_kem_key_kept(DID, &omits, &store, &plc.url, &disabled);
        assert!(unpublished.await.is_ok());

        plc.set_last_op(
            DID,
            json!({
                "rotationKeys": ["did:key:zRotation"],
                "verificationMethods": { "atproto": "did:key:zSig", "atproto_kem": ours },
                "alsoKnownAs": ["at://alice.test"],
                "services": {}
            }),
        );
        let published = ensure_kem_key_kept(DID, &omits, &store, &plc.url, &disabled);
        assert_eq!(
            refusal(published.await),
            "BadRequest(\"IncorrectKemKey\", \"Operation would remove the KEM key\")"
        );
    }
}
