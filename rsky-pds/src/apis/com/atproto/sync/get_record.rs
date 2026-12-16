use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::repo::assert_repo_availability;
use crate::apis::ApiError;
use crate::auth_verifier;
use crate::auth_verifier::OptionalAccessOrAdminToken;
use anyhow::{bail, Result};
use lexicon_cid::Cid;
use rocket::{Responder, State};
use rsky_common::ipld::parse_cid;
use rsky_repo::storage::types::RepoStorage;
use rsky_repo::types::RecordPath;

#[derive(Responder)]
#[response(status = 200, content_type = "application/vnd.ipld.car")]
pub struct BlockResponder(Vec<u8>);

#[allow(clippy::too_many_arguments)]
async fn inner_get_record(
    did: String,
    collection: String,
    rkey: String,
    commit: Option<String>,
    blobstore_factory: &State<BlobstoreFactory>,
    auth: OptionalAccessOrAdminToken,
    actor_store: &State<ActorStore>,
    account_manager: AccountManager,
) -> Result<Vec<u8>> {
    let is_user_or_admin = if let Some(access) = auth.access {
        auth_verifier::is_user_or_admin(access, &did)
    } else {
        false
    };
    let _ = assert_repo_availability(&did, is_user_or_admin, &account_manager).await?;
    let reader = actor_store
        .read(did.clone(), blobstore_factory.blobstore(did.clone()))
        .await?;
    let storage_guard = reader.storage.read().await;
    if let Ok(root) = storage_guard.get_root_detailed().await {
        actor_store.note_exposure(&did, &root.rev).await?;
    }
    let commit: Option<Cid> = match commit {
        Some(commit) => Some(parse_cid(&commit)?),
        None => storage_guard.get_root().await,
    };

    match commit {
        None => bail!("Could not find repo for DID: {did}"),
        Some(commit) => {
            rsky_repo::sync::provider::get_records(
                reader.storage.clone(),
                commit,
                vec![RecordPath { collection, rkey }],
            )
            .await
        }
    }
}

/// Get data blocks needed to prove the existence or non-existence of record in the current version
/// of repo. Does not require auth.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.sync.getRecord?<did>&<collection>&<rkey>&<commit>")]
pub async fn get_record(
    did: String,
    collection: String,
    rkey: String,
    commit: Option<String>, // DEPRECATED: referenced a repo commit by CID, and retrieved record as of that commit
    blobstore_factory: &State<BlobstoreFactory>,
    auth: OptionalAccessOrAdminToken,
    actor_store: &State<ActorStore>,
    account_manager: AccountManager,
) -> Result<BlockResponder, ApiError> {
    match inner_get_record(
        did,
        collection,
        rkey,
        commit,
        blobstore_factory,
        auth,
        actor_store,
        account_manager,
    )
    .await
    {
        Ok(res) => Ok(BlockResponder(res)),
        Err(error) => {
            tracing::error!("@LOG: ERROR: {error}");
            Err(ApiError::from(error))
        }
    }
}
