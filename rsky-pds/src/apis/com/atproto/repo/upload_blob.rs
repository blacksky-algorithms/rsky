use crate::actor_store::blob::BlobMetadata;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::{ActorStore, ActorStoreTransactor};
use crate::apis::ApiError;
use crate::auth_verifier::scope::{BlobUpload, Scoped};
use crate::auth_verifier::AccessOrUserServiceAuth;
use crate::blob_scan::queue::ScanJob;
use crate::blob_scan::BlobScans;
use crate::config::ServerConfig;
use crate::metrics::record_blob_upload;
use crate::rate_limits::{Caller, RateLimits};
use crate::spool::SpoolFile;
use rocket::data::{Data, ToByteUnit};
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome};
use rocket::serde::json::Json;
use rocket::{Request, State};
use rsky_common::BadContentTypeError;
use rsky_lexicon::blob_refs::BlobRef;
use rsky_lexicon::com::atproto::repo::{Blob, BlobOutput};
use rsky_repo::types::{BlobConstraint, PreparedBlobRef};

#[derive(Clone)]
pub struct ContentType {
    pub name: String,
}

/// Used mainly as a way to parse out content-type from request
#[rocket::async_trait]
impl<'r> FromRequest<'r> for ContentType {
    type Error = BadContentTypeError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match req.content_type() {
            None => Outcome::Error((
                Status::UnsupportedMediaType,
                BadContentTypeError::MissingType,
            )),
            Some(content_type) => Outcome::Success(ContentType {
                name: content_type.to_string(),
            }),
        }
    }
}

async fn inner_upload_blob(
    auth: Scoped<BlobUpload, AccessOrUserServiceAuth>,
    blob: Data<'_>,
    content_type: ContentType,
    blobstore_factory: &State<BlobstoreFactory>,
    actor_store: &State<ActorStore>,
    cfg: &State<ServerConfig>,
    scans: Option<(&BlobScans, &str)>,
) -> Result<BlobOutput, ApiError> {
    let requester = auth.did().await?;

    // spooled to disk, one byte past the limit, so a body over the limit
    // is refused without ever being held in memory
    let limit = cfg.service.blob_upload_limit as u64;
    let spool = SpoolFile::new(&cfg.service.upload_spool_dir).await?;
    let written = blob
        .open((limit + 1).bytes())
        .into_file(spool.path())
        .await
        .map_err(anyhow::Error::from)?;
    if written.n.written > limit {
        return Err(ApiError::PayloadTooLarge);
    }
    let actor_store = actor_store
        .transact(
            requester.clone(),
            blobstore_factory.blobstore(requester.clone()),
        )
        .await?;

    let metadata = actor_store
        .blob
        .upload_blob_from_path(content_type.name, spool.path().to_path_buf())
        .await?;
    let (cid, temp_key) = (metadata.cid, metadata.temp_key.clone());
    let mut queued = None;
    let registered = register(&actor_store, &requester, metadata, scans, &mut queued).await;
    if registered.is_err() {
        // a refused upload leaves no copy of its bytes and, unless an
        // earlier upload registered the blob, no scan job either
        if let Err(error) = actor_store.blob.discard_temp(&temp_key, cid).await {
            tracing::error!(%error, "could not remove a refused upload");
        }
        if let (Some((scans, job)), Ok(None)) = (
            &queued,
            actor_store.blob.get_blob_takedown_status(cid).await,
        ) {
            scans.withdraw(job).await;
        }
    }
    let blobref = registered?;

    // Make the blob permanent if a record already references it, in the
    // public repo or in any space. A migration imports the repo and copies
    // the blobs afterwards, so on the new host the record is already indexed
    // and a space record is the only thing wanting this blob.
    let records_for_blob = actor_store
        .blob
        .get_records_for_blob(blobref.get_cid()?)
        .await?;
    let space_wants_blob = actor_store
        .space
        .any_space_references_blob(&blobref.get_cid()?.to_string())
        .await?;

    if !records_for_blob.is_empty() || space_wants_blob {
        actor_store
            .blob
            .verify_blob_and_make_permanent(PreparedBlobRef {
                cid: blobref.get_cid()?,
                mime_type: blobref.get_mime_type().to_string(),
                constraints: BlobConstraint {
                    max_size: None,
                    accept: None,
                },
            })
            .await?;
    }

    record_blob_upload(blobref.get_size().unwrap_or(0).max(0) as u64);

    Ok(BlobOutput {
        blob: Blob {
            r#type: Some("blob".to_string()),
            r#ref: Some(blobref.get_cid()?),
            cid: None,
            mime_type: blobref.get_mime_type().to_string(),
            size: blobref.get_size(),
            original: None,
        },
    })
}

/// Queued before the blob is registered, so no registered blob is ever left
/// without its scan. A blob a moderator has already ruled on is not scanned
/// again, or a reversed takedown would be applied anew.
async fn register<'a>(
    actor_store: &ActorStoreTransactor,
    requester: &str,
    metadata: BlobMetadata,
    scans: Option<(&'a BlobScans, &str)>,
    queued: &mut Option<(&'a BlobScans, ScanJob)>,
) -> anyhow::Result<BlobRef> {
    if let Some((scans, caller_ip)) = scans {
        let mod_version = actor_store.blob.moderation_version(metadata.cid).await?;
        if mod_version == 0 {
            let job = scans
                .enqueue(requester, &metadata, mod_version, caller_ip)
                .await?;
            *queued = job.map(|job| (scans, job));
        }
    }
    actor_store.blob.track_untethered_blob(metadata).await
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all)]
#[rocket::post("/xrpc/com.atproto.repo.uploadBlob", data = "<blob>")]
pub async fn upload_blob(
    // `content_type` first so a request with no content type gets its own
    // guard's rejection before the `blob:` scope check re-reads the same
    // header.
    content_type: ContentType,
    auth: Scoped<BlobUpload, AccessOrUserServiceAuth>,
    blob: Data<'_>,
    blobstore_factory: &State<BlobstoreFactory>,
    actor_store: &State<ActorStore>,
    cfg: &State<ServerConfig>,
    scans: &State<Option<BlobScans>>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<Json<BlobOutput>, ApiError> {
    limits
        .consume_all(
            &crate::rate_limits::UPLOAD_BLOB,
            &caller.ip,
            1,
            caller.bypass,
        )
        .await?;
    match inner_upload_blob(
        auth,
        blob,
        content_type,
        blobstore_factory,
        actor_store,
        cfg,
        scans
            .inner()
            .as_ref()
            .map(|scans| (scans, caller.ip.as_str())),
    )
    .await
    {
        Ok(res) => Ok(Json(res)),
        Err(error) => {
            tracing::error!("{error:?}");
            Err(error)
        }
    }
}
