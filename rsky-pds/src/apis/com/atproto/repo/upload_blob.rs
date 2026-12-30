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
    let blobref = register_or_cleanup(&actor_store, &requester, metadata, scans).await?;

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
async fn cleanup_failed_register(
    actor_store: &ActorStoreTransactor,
    temp_key: &str,
    cid: lexicon_cid::Cid,
    queued: &Option<(&BlobScans, ScanJob)>,
) {
    if let Err(error) = actor_store.blob.discard_temp(temp_key, cid).await {
        tracing::error!(%error, "could not remove a refused upload");
    }
    if let (Some((scans, job)), Ok(None)) =
        (queued, actor_store.blob.get_blob_takedown_status(cid).await)
    {
        scans.withdraw(job).await;
    }
}

async fn register_or_cleanup(
    actor_store: &ActorStoreTransactor,
    requester: &str,
    metadata: crate::actor_store::blob::BlobMetadata,
    scans: Option<(&BlobScans, &str)>,
) -> anyhow::Result<BlobRef> {
    let (cid, temp_key) = (metadata.cid, metadata.temp_key.clone());
    let mut queued = None;
    let registered = register(actor_store, requester, metadata, scans, &mut queued).await;
    if registered.is_err() {
        cleanup_failed_register(actor_store, &temp_key, cid, &queued).await;
    }
    registered
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor_store::blobstore::BlobStore;
    use crate::actor_store::disk_blobstore::DiskBlobStore;
    use crate::blob_scan::client::{
        BlobScanClient, BlobScanRequest, ScanClientError, ScanResult, ScanVerdict,
    };
    use crate::blob_scan::queue::ScanQueue;
    use async_trait::async_trait;
    use bytes::Bytes;
    use std::sync::Arc;

    struct DummyScanner;

    #[async_trait]
    impl BlobScanClient for DummyScanner {
        fn accepts(&self, _size: u64) -> bool {
            true
        }

        async fn scan(
            &self,
            _req: &BlobScanRequest,
            _body: Bytes,
        ) -> std::result::Result<ScanResult, ScanClientError> {
            Ok(ScanResult {
                scan_id: "scn".to_owned(),
                verdict: ScanVerdict::Allow,
            })
        }
    }

    #[tokio::test]
    async fn cleanup_failed_register_removes_temp_and_withdraws_job() {
        let dir = tempfile::tempdir().unwrap();
        let lifecycle = crate::lifecycle::LifecycleStore::open(dir.path().join("lifecycle.sqlite"))
            .await
            .unwrap();
        let actor_store = ActorStore::new(
            &crate::config::ActorStoreConfig {
                directory: dir.path().join("actors").to_string_lossy().to_string(),
                cache_size: 10,
            },
            crate::background::BackgroundQueue::default(),
            lifecycle,
        );
        let did = "did:plc:cleanup";
        let keypair = secp256k1::Keypair::from_secret_key(
            &secp256k1::Secp256k1::new(),
            &secp256k1::SecretKey::from_slice(&[7; 32]).unwrap(),
        );
        actor_store.create(did, &keypair).await.unwrap();
        let blobs_dir = dir.path().join("blobs");
        let tmp_dir = dir.path().join("tmp");
        let q_dir = dir.path().join("quarantine");
        let bs = Arc::new(DiskBlobStore::new(
            did.to_owned(),
            &blobs_dir,
            Some(&tmp_dir),
            Some(&q_dir),
        ));
        let queue = ScanQueue::open(dir.path().join("scans.sqlite"))
            .await
            .unwrap();
        let scans = BlobScans::new(queue.clone(), Arc::new(DummyScanner), false);

        let temp_key = bs.put_temp(b"orphan".to_vec()).await.unwrap();
        let cid = rsky_common::ipld::sha256_to_cid(vec![1; 32]);
        let job = ScanJob {
            did: did.to_owned(),
            cid: cid.to_string(),
            temp_key: Some(temp_key.clone()),
            mime_type: "image/jpeg".to_owned(),
            size: 6,
            mod_version: 0,
            attempts: 0,
            caller_ip: None,
            uploaded_at: "2026-12-28T00:00:00Z".to_owned(),
            queued_at: "2026-12-28T00:00:00Z".to_owned(),
        };
        queue.enqueue(job.clone()).await.unwrap();

        let tx = actor_store
            .transact(did.to_owned(), bs.clone())
            .await
            .unwrap();
        cleanup_failed_register(&tx, &temp_key, cid, &Some((&scans, job))).await;
        drop(tx);
        assert!(!bs.has_temp(temp_key).await.unwrap());
        let depth = queue.depth().await.unwrap();
        assert_eq!((depth.pending, depth.failed), (0, 0));

        // also cover the error log branch when discard_temp fails
        let bad_cfg = aws_config::SdkConfig::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .endpoint_url("http://127.0.0.1:1")
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::SharedCredentialsProvider::new(
                aws_sdk_s3::config::Credentials::new("k", "s", None, None, "test"),
            ))
            .build();
        let bad_bs = Arc::new(crate::actor_store::aws::s3::S3BlobStore::new(
            did.to_owned(),
            &bad_cfg,
            Some("bucket".to_owned()),
            false,
        ));
        let bad_tx = actor_store.transact(did.to_owned(), bad_bs).await.unwrap();
        cleanup_failed_register(&bad_tx, "missing", cid, &None).await;
        drop(bad_tx);

        // cover register_or_cleanup error path when track_untethered_blob fails
        let taken_down = bs.put_temp(b"blocked".to_vec()).await.unwrap();
        let blocked_cid = rsky_common::ipld::sha256_to_cid(vec![9; 32]);
        let tx = actor_store
            .transact(did.to_owned(), bs.clone())
            .await
            .unwrap();
        tx.blob
            .reject_scanned(
                blocked_cid,
                None,
                0,
                "scn-blocked".to_owned(),
                "image/jpeg".to_owned(),
                7,
            )
            .await
            .unwrap();
        let meta = crate::actor_store::blob::BlobMetadata {
            temp_key: taken_down.clone(),
            size: 7,
            cid: blocked_cid,
            mime_type: "image/jpeg".to_owned(),
            width: None,
            height: None,
        };
        assert!(
            register_or_cleanup(&tx, did, meta, Some((&scans, "127.0.0.1")))
                .await
                .is_err()
        );
        drop(tx);
        assert!(!bs.has_temp(taken_down).await.unwrap());
    }
}
