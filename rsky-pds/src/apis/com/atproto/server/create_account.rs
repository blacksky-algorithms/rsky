use crate::account_manager::helpers::account::AccountStatus;
use crate::account_manager::{AccountManager, CreateAccountOpts};
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::server::safe_resolve_did_doc;
use crate::apis::ApiError;
use crate::auth_verifier::UserDidAuthOptional;
use crate::com::atproto::server::PDS_PLC_ROTATION_KEYPAIR;
use crate::config::ServerConfig;
use crate::handle::{normalize_and_validate_handle, HandleValidationContext, HandleValidationOpts};
use crate::kem::kem_did_key;
use crate::metrics::record_account_created;
use crate::plc::operations::{create_op, CreateAtprotoOpInput};
use crate::plc::types::{OpOrTombstone, Operation};
use crate::rate_limits::{Caller, RateLimits};
use crate::SharedSequencer;
use crate::{plc, SharedIdResolver};
use email_address::*;
use rocket::serde::json::Json;
use rocket::State;
use rsky_common::env::env_str;
use rsky_crypto::utils::encode_did_key;
use rsky_lexicon::com::atproto::server::{CreateAccountInput, CreateAccountOutput};
use secp256k1::{Keypair, Secp256k1};
use std::env;

#[derive(Clone)]
pub struct TransformedCreateAccountInput {
    pub email: String,
    pub handle: String,
    pub did: String,
    pub invite_code: Option<String>,
    pub password: String,
    pub plc_op: Option<Operation>,
    pub deactivated: bool,
    /// Generated per account, and already named by `plc_op` when there is one.
    pub signing_key: Keypair,
    /// The `#atproto_kem` key `plc_op` names. An account that brings its own DID has none yet.
    pub kem_key: Option<p256::SecretKey>,
}

//TODO: Potential for taking advantage of async better
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.server.createAccount",
    format = "json",
    data = "<body>"
)]
pub async fn server_create_account(
    body: Json<CreateAccountInput>,
    auth: UserDidAuthOptional,
    admin: Option<crate::auth_verifier::AdminToken>,
    sequencer: &State<SharedSequencer>,
    blobstore_factory: &State<BlobstoreFactory>,
    cfg: &State<ServerConfig>,
    id_resolver: &State<SharedIdResolver>,
    account_manager: AccountManager,
    actor_store: &State<ActorStore>,
    lifecycle_store: &State<crate::lifecycle::LifecycleStore>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<Json<CreateAccountOutput>, ApiError> {
    limits
        .consume_all(
            &crate::rate_limits::CREATE_ACCOUNT,
            &caller.ip,
            1,
            caller.bypass,
        )
        .await?;
    let requester = match auth.access {
        Some(access) if access.credentials.is_some() => access.credentials.unwrap().iss,
        _ => None,
    };
    let is_admin = admin.is_some();
    create_account_for(
        body.into_inner(),
        requester,
        is_admin,
        sequencer,
        blobstore_factory,
        cfg,
        id_resolver,
        &account_manager,
        actor_store,
        lifecycle_store,
    )
    .await
    .map(Json)
}

/// Creates the account `input` describes, for the XRPC method and the
/// sign-up page alike: the actor store and repository, the PLC identity
/// when this server makes one, the account rows, and the firehose events.
#[allow(clippy::too_many_arguments)]
pub async fn create_account_for(
    input: CreateAccountInput,
    requester: Option<String>,
    is_admin: bool,
    sequencer: &State<SharedSequencer>,
    blobstore_factory: &State<BlobstoreFactory>,
    cfg: &State<ServerConfig>,
    id_resolver: &State<SharedIdResolver>,
    account_manager: &AccountManager,
    actor_store: &State<ActorStore>,
    lifecycle_store: &State<crate::lifecycle::LifecycleStore>,
) -> Result<CreateAccountOutput, ApiError> {
    tracing::info!("Creating new user account");
    // @TODO: Evaluate if we need to validate for entryway PDS
    let TransformedCreateAccountInput {
        email,
        handle,
        did,
        invite_code,
        password,
        deactivated,
        plc_op,
        signing_key,
        kem_key,
    } = validate_inputs_for_local_pds(
        cfg,
        id_resolver,
        input,
        requester,
        is_admin,
        account_manager,
    )
    .await?;

    // Create new actor repo TODO: Proper rollback
    let blobstore = blobstore_factory.blobstore(did.clone());
    let created = actor_store.create_with_kem_key(&did, &signing_key, kem_key.as_ref());
    if let Err(error) = created.await {
        tracing::error!("Failed to create actor store\n{:?}", error);
        return Err(ApiError::from(error));
    }
    let commit = {
        let actor_txn = match actor_store.transact(did.clone(), blobstore.clone()).await {
            Ok(actor_txn) => actor_txn,
            Err(error) => {
                tracing::error!("Failed to open actor store\n{:?}", error);
                actor_store.destroy(&did, blobstore.clone()).await?;
                return Err(ApiError::RuntimeError);
            }
        };
        match actor_txn.create_repo(Vec::new(), !deactivated).await {
            Ok(commit) => commit,
            Err(error) => {
                tracing::error!("Failed to create repo\n{:?}", error);
                actor_store.destroy(&did, blobstore.clone()).await?;
                return Err(ApiError::RuntimeError);
            }
        }
    };

    // Generate a real did with PLC
    match plc_op {
        None => {}
        Some(op) => {
            let plc_url = env_str("PDS_DID_PLC_URL").unwrap_or("https://plc.directory".to_owned());
            let plc_client = plc::Client::new(plc_url);
            match plc_client
                .send_operation(&did, &OpOrTombstone::Operation(op))
                .await
            {
                Ok(_) => {
                    tracing::info!("Succesfully sent PLC Operation")
                }
                Err(_) => {
                    tracing::error!("Failed to create did:plc");
                    actor_store.destroy(&did, blobstore.clone()).await?;
                    return Err(ApiError::RuntimeError);
                }
            }
        }
    }

    let did_doc = match safe_resolve_did_doc(id_resolver, &did, Some(true)).await {
        Ok(res) => res,
        Err(error) => {
            tracing::error!("Error resolving DID Doc\n{error}");
            actor_store.destroy(&did, blobstore.clone()).await?;
            return Err(ApiError::RuntimeError);
        }
    };

    // Create Account
    let invited = invite_code.is_some();
    let (access_jwt, refresh_jwt);
    match account_manager
        .create_account(CreateAccountOpts {
            did: did.clone(),
            handle: handle.clone(),
            email: Some(email),
            password: Some(password),
            repo_cid: commit.commit_data.cid,
            repo_rev: commit.commit_data.rev.clone(),
            invite_code,
            deactivated: Some(deactivated),
        })
        .await
    {
        Ok(res) => {
            (access_jwt, refresh_jwt) = res;
            record_account_created(
                if is_admin { "admin" } else { "self_service" },
                invited,
                deactivated,
            );
        }
        Err(error) => {
            tracing::error!("Error creating account\n{error}");
            actor_store.destroy(&did, blobstore.clone()).await?;
            return Err(ApiError::RuntimeError);
        }
    }

    if !deactivated {
        let mut lock = sequencer.sequencer.write().await;
        match lock
            .sequence_identity_evt(did.clone(), Some(handle.clone()))
            .await
        {
            Ok(_) => {
                tracing::debug!("Sequenece identity event succeeded");
            }
            Err(error) => {
                tracing::error!("Sequence Identity Event failed\n{error}");
                return Err(ApiError::RuntimeError);
            }
        }
        match lock
            .sequence_account_evt(did.clone(), AccountStatus::Active)
            .await
        {
            Ok(_) => {
                tracing::debug!("Sequence account event succeeded");
            }
            Err(error) => {
                tracing::error!("Sequence Account Event failed\n{error}");
                return Err(ApiError::RuntimeError);
            }
        }
        drop(lock);
        // the repository's first commit and its sync event were committed
        // as intents with the store; deliver them after the account events
        let published = crate::publication::publish_pending(
            actor_store,
            sequencer,
            account_manager,
            &did,
            None,
        )
        .await;
        if let Err(error) = published {
            tracing::error!("Sequence commit failed\n{error}");
            return Err(ApiError::RuntimeError);
        }
    }
    match account_manager
        .update_repo_root(did.clone(), commit.commit_data.cid, commit.commit_data.rev)
        .await
    {
        Ok(_) => {
            tracing::debug!("Successfully updated repo root");
        }
        Err(error) => {
            tracing::error!("Update Repo Root failed\n{error}");
            return Err(ApiError::RuntimeError);
        }
    }

    let converted_did_doc;
    match did_doc {
        None => converted_did_doc = None,
        Some(did_doc) => match serde_json::to_value(did_doc) {
            Ok(res) => converted_did_doc = Some(res),
            Err(error) => {
                tracing::error!("Did Doc failed conversion\n{error}");
                return Err(ApiError::RuntimeError);
            }
        },
    }

    // a DID deleted here earlier may be created again; its purge
    // obligation, if any, stays until the objects are gone
    lifecycle_store.clear_tombstone(&did).await?;
    Ok(CreateAccountOutput {
        access_jwt,
        refresh_jwt,
        handle,
        did,
        did_doc: converted_did_doc,
    })
}

/// Validates Create Account Parameters and builds PLC Operation if needed
#[allow(clippy::too_many_arguments)]
pub async fn validate_inputs_for_local_pds(
    cfg: &State<ServerConfig>,
    id_resolver: &State<SharedIdResolver>,
    input: CreateAccountInput,
    requester: Option<String>,
    is_admin: bool,
    account_manager: &AccountManager,
) -> Result<TransformedCreateAccountInput, ApiError> {
    let did: String;
    let plc_op;
    let deactivated: bool;
    let email;

    //PLC Op Validation
    if input.plc_op.is_some() {
        return Err(ApiError::InvalidRequest(
            "Unsupported input: `plcOp`".to_string(),
        ));
    }

    let invite_code = resolve_invite_code(cfg.invites.required, input.invite_code.as_deref())?;

    //Email Validation
    if input.email.is_none() {
        return Err(ApiError::InvalidEmail);
    };
    match input.email {
        None => return Err(ApiError::InvalidEmail),
        Some(ref input_email) => {
            let e_slice: &str = &input_email[..]; // take a full slice of the string
            if !EmailAddress::is_valid(e_slice) {
                return Err(ApiError::InvalidEmail);
            } else {
                email = input_email.clone();
            }
        }
    }

    // Normalize and Ensure Valid Handle
    let opts = HandleValidationOpts {
        handle: input.handle.clone(),
        did: requester.clone(),
        allow_reserved: None,
    };
    let validation_ctx = HandleValidationContext {
        server_config: cfg,
        id_resolver,
    };
    let handle = normalize_and_validate_handle(opts, validation_ctx).await?;

    // Check Handle and Email are still available
    let handle_accnt = account_manager.get_account(&handle, None).await?;
    let email_accnt = account_manager.get_account_by_email(&email, None).await?;
    if handle_accnt.is_some() {
        return Err(ApiError::HandleNotAvailable);
    } else if email_accnt.is_some() {
        return Err(ApiError::EmailNotAvailable);
    }

    // Check password  exists
    let password = match input.password {
        None => return Err(ApiError::InvalidPassword),
        Some(ref pass) => pass.clone(),
    };

    // One key per account, generated before the PLC create op so the op and
    // the actor store's key file name the same key.
    let signing_key = Keypair::new(&Secp256k1::new(), &mut rand::thread_rng());
    let kem_key;

    match input.did {
        Some(input_did) => {
            if !is_admin && Some(&input_did) != requester.as_ref() {
                return Err(ApiError::AuthRequiredError(format!(
                    "Missing auth to create account with did: {input_did}"
                )));
            }
            did = input_did;
            plc_op = None;
            deactivated = true;
            kem_key = None;
        }
        None => {
            // In the genesis operation, so the DID document never lacks the key.
            let key = p256::SecretKey::random(&mut rand::thread_rng());
            let res = format_did_and_plc_op(input, &signing_key, &key).await?;
            did = res.0;
            plc_op = Some(res.1);
            deactivated = false;
            kem_key = Some(key);
        }
    };

    Ok(TransformedCreateAccountInput {
        email,
        handle,
        did,
        invite_code,
        password,
        plc_op,
        deactivated,
        signing_key,
        kem_key,
    })
}

#[tracing::instrument(skip_all)]
async fn format_did_and_plc_op(
    input: CreateAccountInput,
    signing_key: &Keypair,
    kem_key: &p256::SecretKey,
) -> Result<(String, Operation), ApiError> {
    let kem_key = kem_did_key(kem_key)?;
    let mut rotation_keys: Vec<String> = Vec::new();

    //Add user provided rotation key
    if let Some(recovery_key) = &input.recovery_key {
        rotation_keys.push(recovery_key.clone());
    }

    //Add PDS rotation key
    rotation_keys.push(encode_did_key(&PDS_PLC_ROTATION_KEYPAIR.public_key()));

    //Build PLC Create Operation

    let create_op_input = CreateAtprotoOpInput {
        signing_key: encode_did_key(&signing_key.public_key()),
        handle: input.handle,
        pds: format!(
            "https://{}",
            env::var("PDS_HOSTNAME").unwrap_or("localhost".to_owned())
        ),
        rotation_keys,
        kem_key: Some(kem_key),
    };
    let response = match create_op(create_op_input, PDS_PLC_ROTATION_KEYPAIR.secret_key()).await {
        Ok(res) => res,
        Err(error) => {
            tracing::error!("{error}");
            return Err(ApiError::RuntimeError);
        }
    };

    Ok(response)
}

// Clients send an empty inviteCode when the server advertises no invite
// requirement, and an unrequired code must not be validated or consumed.
fn resolve_invite_code(required: bool, provided: Option<&str>) -> Result<Option<String>, ApiError> {
    let code = provided.map(str::trim).filter(|code| !code.is_empty());
    match (required, code) {
        (true, None) => Err(ApiError::InvalidInviteCode),
        (true, Some(code)) => Ok(Some(code.to_string())),
        (false, _) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_invite_code;
    use super::validate_inputs_for_local_pds;
    use crate::account_manager::tests::{init_env, test_manager};
    use crate::apis::ApiError;
    use crate::config::{
        ActorStoreConfig, BlobstoreConfig, CoreConfig, IdentityConfig, InvitesConfig, ServerConfig,
        ServiceDbConfig, SubscriptionConfig,
    };
    use crate::spaces_migration::{MigrationConfig, MigrationState};
    use crate::SharedIdResolver;
    use rsky_identity::safe_fetch::NetworkPolicy;
    use rsky_identity::types::IdentityResolverOpts;
    use rsky_identity::IdResolver;
    use rsky_lexicon::com::atproto::server::CreateAccountInput;
    use rocket::State;
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn build_dns_txt_response(query: &[u8], did: &str) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let mut i = 12;
        while i < query.len() {
            let label_len = query[i] as usize;
            if label_len == 0 {
                i += 1;
                break;
            }
            i += 1 + label_len;
        }
        if i + 4 > query.len() {
            return None;
        }
        let question = &query[12..i + 4];
        let txt = format!("did={did}");
        let txt_rdata = {
            let bytes = txt.as_bytes();
            let mut out = vec![bytes.len() as u8];
            out.extend_from_slice(bytes);
            out
        };
        let rdlength = (txt_rdata.len() as u16).to_be_bytes();
        let mut response = Vec::new();
        response.extend_from_slice(&query[0..2]);
        response.extend_from_slice(&[0x81, 0x80]);
        response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        response.extend_from_slice(question);
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&[0x00, 0x10, 0x00, 0x01]);
        response.extend_from_slice(&[0x00, 0x00, 0x0e, 0x10]);
        response.extend_from_slice(&rdlength);
        response.extend_from_slice(&txt_rdata);
        Some(response)
    }

  /// Backup handle resolution uses nameserver port 8080; keep this test alone on that port.
    fn spawn_backup_dns_server(did: &str) -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let did = did.to_string();
        std::thread::spawn(move || {
            let socket = UdpSocket::bind("127.0.0.1:8080").expect("bind backup DNS server");
            socket
                .set_read_timeout(Some(Duration::from_millis(500)))
                .ok();
            while !stop_flag.load(Ordering::Relaxed) {
                let mut buf = [0u8; 512];
                let Ok((len, addr)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                if let Some(resp) = build_dns_txt_response(&buf[..len], &did) {
                    let _ = socket.send_to(&resp, addr);
                }
            }
        });
        std::thread::sleep(Duration::from_millis(50));
        stop
    }

    fn test_server_config(service_handle_domains: Vec<String>) -> ServerConfig {
        ServerConfig {
            service: CoreConfig {
                port: 2583,
                hostname: "pds.example.com".to_string(),
                public_url: "https://pds.example.com".to_string(),
                did: "did:web:pds.example.com".to_string(),
                version: None,
                privacy_policy_url: None,
                terms_of_service_url: None,
                accepting_imports: true,
                blob_upload_limit: 5 * 1024 * 1024,
                contact_email_address: None,
                dev_mode: false,
                coexistence: false,
                write_allowlist_file: None,
                read_only: false,
                shutdown_grace_secs: 100,
                upload_spool_dir: std::env::temp_dir()
                    .join("rsky-pds-test-spool")
                    .to_string_lossy()
                    .to_string(),
                account_ui_sessions_since: None,
                account_ui_enabled: true,
            },
            mod_service: None,
            report_service: None,
            bsky_app_view: None,
            subscription: SubscriptionConfig {
                max_buffer: 1,
                repo_backfill_limit_ms: 1,
            },
            invites: InvitesConfig {
                required: false,
                interval: None,
                epoch: None,
            },
            identity: IdentityConfig {
                plc_url: "http://127.0.0.1:1".to_string(),
                resolver_timeout: 5_000,
                cache_state_ttl: 0,
                cache_max_ttl: 0,
                recovery_did_key: None,
                service_handle_domains,
                extra_handle_domains: vec![],
                handle_backup_name_servers: Some(vec!["127.0.0.1".to_string()]),
                enable_did_doc_with_session: false,
            },
            crawlers: vec![],
            actor_store: ActorStoreConfig {
                directory: "/tmp/rsky-test-actors".to_string(),
                cache_size: 10,
            },
            service_db: ServiceDbConfig {
                account_db_location: "/tmp/rsky-test-account.sqlite".to_string(),
                sequencer_db_location: "/tmp/rsky-test-sequencer.sqlite".to_string(),
                did_cache_db_location: "/tmp/rsky-test-did-cache.sqlite".to_string(),
                lifecycle_db_location: "/tmp/rsky-test-lifecycle.sqlite".to_string(),
                lock_dir: "/tmp/rsky-test-locks".to_string(),
                blob_attempts_db_location: "/tmp/rsky-test-blob-attempts.sqlite".to_string(),
                blob_generations_db_location: "/tmp/rsky-test-blob-generations.sqlite".to_string(),
                repair_db_location: "/tmp/rsky-test-repair.sqlite".to_string(),
            },
            blobstore: BlobstoreConfig::Disk {
                location: "/tmp/rsky-test-blobs".to_string(),
                tmp_location: None,
            },
            spaces_migration: MigrationConfig {
                state: MigrationState::Disabled,
                publish_interval: Duration::from_secs(60),
            },
        }
    }

    fn test_id_resolver() -> SharedIdResolver {
        SharedIdResolver {
            id_resolver: tokio::sync::RwLock::new(
                IdResolver::new(IdentityResolverOpts {
                    timeout: Some(Duration::from_secs(5)),
                    plc_url: Some("http://127.0.0.1:1".to_string()),
                    did_cache: None,
                    backup_nameservers: Some(vec!["127.0.0.1".to_string()]),
                })
                .with_network(NetworkPolicy::PERMISSIVE),
            ),
        }
    }

    #[tokio::test]
    async fn migrated_external_custom_domain_handle_is_accepted() {
        init_env();
        let did = "did:plc:kxwuqjh2b7atpid3eoxu5h24";
        let _dns = spawn_backup_dns_server(did);
        let (_dir, account_manager) = test_manager().await;
        let cfg = test_server_config(vec![".pds.example.com".to_string()]);
        let cfg = State::from(&cfg);
        let id_resolver = test_id_resolver();
        let id_resolver = State::from(&id_resolver);
        let input = CreateAccountInput {
            email: Some("user@example.com".to_string()),
            handle: "migrate.test".to_string(),
            did: Some(did.to_string()),
            invite_code: None,
            verification_code: None,
            verification_phone: None,
            password: Some("password123".to_string()),
            recovery_key: None,
            plc_op: None,
        };
        let result = validate_inputs_for_local_pds(
            &cfg,
            &id_resolver,
            input,
            Some(did.to_string()),
            true,
            &account_manager,
        )
        .await;
        assert!(result.is_ok(), "expected Ok, got {:?}", result.err());
        let transformed = result.unwrap();
        assert_eq!(transformed.handle, "migrate.test");
        assert_eq!(transformed.did, did);
    }

    #[tokio::test]
    async fn external_custom_domain_handle_without_did_is_unsupported() {
        init_env();
        let (_dir, account_manager) = test_manager().await;
        let cfg = test_server_config(vec![".pds.example.com".to_string()]);
        let cfg = State::from(&cfg);
        let id_resolver = test_id_resolver();
        let id_resolver = State::from(&id_resolver);
        let input = CreateAccountInput {
            email: Some("user@example.com".to_string()),
            handle: "migrate.test".to_string(),
            did: None,
            invite_code: None,
            verification_code: None,
            verification_phone: None,
            password: Some("password123".to_string()),
            recovery_key: None,
            plc_op: None,
        };
        let result = validate_inputs_for_local_pds(
            &cfg,
            &id_resolver,
            input,
            None,
            false,
            &account_manager,
        )
        .await;
        assert!(matches!(result, Err(ApiError::UnsupportedDomain)));
    }

    #[test]
    fn unrequired_invite_codes_are_dropped() {
        assert_eq!(resolve_invite_code(false, None).unwrap(), None);
        assert_eq!(resolve_invite_code(false, Some("")).unwrap(), None);
        assert_eq!(resolve_invite_code(false, Some("abc-def")).unwrap(), None);
    }

    #[test]
    fn required_invite_codes_must_be_present() {
        assert!(matches!(
            resolve_invite_code(true, None),
            Err(ApiError::InvalidInviteCode)
        ));
        assert!(matches!(
            resolve_invite_code(true, Some("  ")),
            Err(ApiError::InvalidInviteCode)
        ));
        assert_eq!(
            resolve_invite_code(true, Some(" abc-def ")).unwrap(),
            Some("abc-def".to_string())
        );
    }
}
