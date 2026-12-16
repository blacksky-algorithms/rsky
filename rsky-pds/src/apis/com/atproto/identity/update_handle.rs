use crate::account_manager::helpers::account::AvailabilityFlags;
use crate::account_manager::AccountManager;
use crate::apis::com::atproto::server::PDS_PLC_ROTATION_KEYPAIR;
use crate::apis::ApiError;
use crate::auth_verifier::scope::{IdentityHandle, Scoped};
use crate::auth_verifier::AccessStandardCheckTakedown;
use crate::config::ServerConfig;
use crate::handle::{normalize_and_validate_handle, HandleValidationContext, HandleValidationOpts};
use crate::rate_limits::{Caller, RateLimits};
use crate::{plc, SharedIdResolver, SharedSequencer};
use anyhow::{bail, Result};
use rocket::serde::json::Json;
use rocket::State;
use rsky_common::env::env_str;
use rsky_lexicon::com::atproto::identity::UpdateHandleInput;

/// Validates `handle`, records it for `requester` in the directory and the
/// account, and announces the identity change.
#[tracing::instrument(skip_all)]
pub(crate) async fn update_handle_for(
    requester: String,
    handle: String,
    sequencer: &SharedSequencer,
    server_config: &ServerConfig,
    id_resolver: &SharedIdResolver,
    account_manager: &AccountManager,
) -> Result<()> {
    let opts = HandleValidationOpts {
        handle,
        did: Some(requester.clone()),
        allow_reserved: None,
    };
    let validation_ctx = HandleValidationContext {
        server_config: server_config.into(),
        id_resolver: id_resolver.into(),
    };
    let handle = normalize_and_validate_handle(opts, validation_ctx).await?;

    let account = account_manager
        .get_account(
            &handle,
            Some(AvailabilityFlags {
                include_deactivated: Some(true),
                include_taken_down: None,
            }),
        )
        .await?;

    match account {
        Some(account) if account.did != requester => bail!("Handle already taken: {handle}"),
        Some(_) => (),
        None => {
            // Only did:plc identities carry the handle in a directory this
            // server can write; a did:web document's alsoKnownAs is edited by
            // whoever hosts it.
            if requester.starts_with("did:plc:") {
                let plc_url =
                    env_str("PDS_DID_PLC_URL").unwrap_or("https://plc.directory".to_owned());
                let plc_client = plc::Client::new(plc_url);
                plc_client
                    .update_handle(&requester, &PDS_PLC_ROTATION_KEYPAIR.secret_key(), &handle)
                    .await?;
            }
            account_manager.update_handle(&requester, &handle).await?;
        }
    }
    let mut lock = sequencer.sequencer.write().await;
    match lock
        .sequence_identity_evt(requester.clone(), Some(handle.clone()))
        .await
    {
        Ok(_) => (),
        Err(error) => tracing::error!("Error: {}; DID: {}; Handle: {}", error, &requester, &handle),
    };
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.identity.updateHandle",
    format = "json",
    data = "<body>"
)]
pub async fn update_handle(
    body: Json<UpdateHandleInput>,
    sequencer: &State<SharedSequencer>,
    server_config: &State<ServerConfig>,
    id_resolver: &State<SharedIdResolver>,
    auth: Scoped<IdentityHandle, AccessStandardCheckTakedown>,
    account_manager: AccountManager,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<(), ApiError> {
    let did = auth.did().await?;
    limits
        .consume_all(&crate::rate_limits::UPDATE_HANDLE, &did, 1, caller.bypass)
        .await?;
    let UpdateHandleInput { handle } = body.into_inner();
    match update_handle_for(
        did,
        handle,
        sequencer,
        server_config,
        id_resolver,
        &account_manager,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(error) => match error.downcast::<crate::handle::errors::Error>() {
            Ok(refusal) => Err(refusal.into()),
            Err(error) => {
                tracing::error!("@LOG: ERROR: {error}");
                Err(ApiError::RuntimeError)
            }
        },
    }
}
