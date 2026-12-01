use crate::account_manager::helpers::account::AvailabilityFlags;
use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::server::assert_valid_did_documents_for_service;
use crate::apis::ApiError;
use crate::auth_verifier::scope::{OAuthForbidden, Scoped};
use crate::auth_verifier::AccessFull;
use crate::config::ServerConfig;
use crate::spaces_migration::MigrationState;
use crate::SharedSequencer;
use rocket::State;
use rsky_syntax::handle::INVALID_HANDLE;

#[tracing::instrument(skip_all)]
async fn inner_activate_account(
    auth: Scoped<OAuthForbidden, AccessFull>,
    sequencer: &State<SharedSequencer>,
    blobstore_factory: &State<BlobstoreFactory>,
    actor_store: &State<ActorStore>,
    cfg: &State<ServerConfig>,
    account_manager: AccountManager,
) -> Result<(), ApiError> {
    let requester = auth.did().await?;
    activate_account_for(
        requester,
        sequencer,
        blobstore_factory,
        actor_store,
        &account_manager,
        cfg.spaces_migration.state,
    )
    .await
}

/// Activates `requester` and announces it on the firehose, for the XRPC
/// method and the browser pages alike.
pub async fn activate_account_for(
    requester: String,
    sequencer: &SharedSequencer,
    blobstore_factory: &BlobstoreFactory,
    actor_store: &ActorStore,
    account_manager: &AccountManager,
    migration: MigrationState,
) -> Result<(), ApiError> {
    let account = account_manager
        .get_account(
            &requester,
            Some(AvailabilityFlags {
                include_deactivated: Some(true),
                include_taken_down: None,
            }),
        )
        .await?;

    if let Some(account) = account {
        assert_valid_did_documents_for_service(actor_store, requester.clone(), migration).await?;
        account_manager.activate_account(&requester).await?;

        let actor_store = actor_store
            .read(
                requester.clone(),
                blobstore_factory.blobstore(requester.clone()),
            )
            .await?;
        let sync_data = actor_store.get_sync_event_data().await?;

        // @NOTE: we're over-emitting for now for backwards compatibility, can reduce this in the future
        let status = account_manager.get_account_status(&requester).await?;
        let mut lock = sequencer.sequencer.write().await;
        lock.sequence_account_evt(requester.clone(), status).await?;

        let handle = account.handle.unwrap_or(INVALID_HANDLE.to_string());
        lock.sequence_identity_evt(requester.clone(), Some(handle))
            .await?;
        lock.sequence_sync_evt(requester, sync_data).await?;
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "AccountNotFound".to_string(),
            "user not found".to_string(),
        ))
    }
}

#[tracing::instrument(skip_all)]
#[rocket::post("/xrpc/com.atproto.server.activateAccount")]
pub async fn activate_account(
    auth: Scoped<OAuthForbidden, AccessFull>,
    sequencer: &State<SharedSequencer>,
    blobstore_factory: &State<BlobstoreFactory>,
    actor_store: &State<ActorStore>,
    cfg: &State<ServerConfig>,
    account_manager: AccountManager,
) -> Result<(), ApiError> {
    match inner_activate_account(
        auth,
        sequencer,
        blobstore_factory,
        actor_store,
        cfg,
        account_manager,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(error) => Err(error),
    }
}
