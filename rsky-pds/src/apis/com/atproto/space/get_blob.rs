use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::{BlobNotFoundError, BlobstoreFactory};
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::{open_local_repo, parse_space_uri, space_error};
use crate::apis::ApiError;
use crate::exports::{BlobBody, Exports};
use crate::space_auth::{authorize_space_read, is_space_user_or_admin, SpaceExportAuth};
use crate::space_scope::SpaceRequest;
use lexicon_cid::Cid;
use rocket::http::Header;
use rocket::{Responder, State};
use std::str::FromStr;

#[derive(Responder)]
pub struct SpaceBlobResponder(BlobBody, Header<'static>, Header<'static>);

/// Fetch a blob referenced by a record in the space. Authorization requires
/// the blob to be referenced from the space (space_blob_ref).
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.space.getBlob?<space>&<repo>&<cid>")]
#[allow(clippy::too_many_arguments)]
pub async fn space_get_blob(
    space: String,
    repo: String,
    cid: String,
    auth: SpaceExportAuth,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: AccountManager,
    exports: &State<Exports>,
) -> Result<SpaceBlobResponder, ApiError> {
    let SpaceExportAuth(auth) = auth;
    let space_id = parse_space_uri(&space)?;
    authorize_space_read(&auth, &space_id, &repo, &SpaceRequest::ReadSelf)?;
    let reader = open_local_repo(
        actor_store,
        blobstore_factory,
        &account_manager,
        &repo,
        is_space_user_or_admin(&auth, &repo),
    )
    .await?;
    // A space repo holding no commit yet has no blob in it, which is
    // `BlobNotFound` below, not `RepoNotFound` here. The reference gates
    // nothing up front: `getBlob.ts` asserts the read and the account, then
    // answers `BlobNotFound` when `isBlobInSpace` says no, deliberately not
    // revealing whether an unreferenced blob exists. A deleted repo is still
    // refused.
    //
    // The name is the thing a caller reads, so a difference in name alone
    // is still a difference that matters: Comail's certification uploads an
    // unreferenced blob and requires 404, or 400 with code `BlobNotFound`,
    // before it will accept that the host withholds it. `RepoNotFound` fails
    // that check. (`3775f0dd` left this path alone on the opposite reading,
    // that the name mattered less than whether the call answered.)
    reader
        .space
        .readable_repo_state(&space_id.uri())
        .await
        .map_err(space_error)?;
    let referenced = reader
        .space
        .space_references_blob(&space_id.uri(), &cid)
        .await
        .map_err(space_error)?;
    if !referenced {
        return Err(ApiError::BlobNotFound);
    }
    let parsed_cid =
        Cid::from_str(&cid).map_err(|_| ApiError::InvalidRequest(format!("invalid cid: {cid}")))?;
    let slot = exports.blob_slot().await?;
    match reader.blob.get_blob(parsed_cid).await {
        Ok(found) => Ok(SpaceBlobResponder(
            BlobBody::new(
                found.stream.into_async_read(),
                found.size as usize,
                found.mime_type,
                slot,
            ),
            Header::new("x-content-type-options", "nosniff"),
            Header::new(
                "content-disposition",
                format!("attachment; filename=\"{parsed_cid}\""),
            ),
        )),
        Err(error) => {
            if error.downcast_ref::<BlobNotFoundError>().is_some() {
                Err(ApiError::BlobNotFound)
            } else {
                tracing::error!("blob fetch failed: {error}");
                Err(ApiError::RuntimeError)
            }
        }
    }
}
