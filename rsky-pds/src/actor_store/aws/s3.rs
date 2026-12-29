// based on https://github.com/bluesky-social/atproto/blob/main/packages/aws/src/s3.ts
use crate::actor_store::blobstore::{BlobNotFoundError, BlobStore, DeleteError, ObjectKind};
use crate::blob_attempts::{AttemptJournal, AttemptOutcome};
use anyhow::{Context, Result};
use aws_config::retry::RetryConfig;
use aws_config::SdkConfig;
use aws_sdk_s3 as s3;
use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::operation::put_object::builders::PutObjectFluentBuilder;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{Delete, ObjectIdentifier};
use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use lexicon_cid::Cid;
use rsky_common::get_random_str;

struct MoveObject {
    from: String,
    to: String,
}

#[derive(Clone)]
pub struct S3BlobStore {
    client: s3::Client,
    pub did: String,
    pub bucket: String,
    path_style: bool,
    attempts: Option<AttemptJournal>,
}

impl std::fmt::Debug for S3BlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3BlobStore")
            .field("did", &self.did)
            .field("bucket", &self.bucket)
            .finish_non_exhaustive()
    }
}

/// A request the service never confirmed: it may still take effect.
#[derive(Debug, thiserror::Error)]
#[error("unconfirmed: {0}")]
pub struct Unconfirmed(String);

/// Tells a refusal the service sent from a request that got no answer.
fn classify<
    E: std::error::Error + Send + Sync + 'static,
    R: std::fmt::Debug + Send + Sync + 'static,
>(
    err: SdkError<E, R>,
) -> anyhow::Error {
    match &err {
        SdkError::DispatchFailure(_) | SdkError::TimeoutError(_) | SdkError::ResponseError(_) => {
            anyhow::Error::new(Unconfirmed(err.to_string()))
        }
        _ => anyhow::Error::new(err),
    }
}

// Works with any S3-compatible object storage service. A configured bucket
// holds all actors under did-prefixed keys; legacy deployments without a
// configured bucket keep one bucket per actor named after the DID.
impl S3BlobStore {
    /// The client never retries on its own: a request that timed out may
    /// still complete, and a hidden retry would report one success for two
    /// attempts. The caller journals each attempt instead.
    ///
    /// Objects are written without an ACL, as the reference PDS writes them;
    /// what is readable is the bucket's policy, not a per-object grant.
    pub fn new(
        did: String,
        cfg: &SdkConfig,
        bucket: Option<String>,
        force_path_style: bool,
    ) -> Self {
        let config = s3::config::Builder::from(cfg)
            .retry_config(RetryConfig::disabled())
            .force_path_style(force_path_style)
            .build();
        let client = aws_sdk_s3::Client::from_conf(config);
        let bucket = bucket.unwrap_or_else(|| did.clone());
        S3BlobStore {
            client,
            did,
            bucket,
            path_style: force_path_style,
            attempts: None,
        }
    }

    pub fn path_style(&self) -> bool {
        self.path_style
    }

    pub fn with_attempts(mut self, attempts: AttemptJournal) -> Self {
        self.attempts = Some(attempts);
        self
    }

    pub fn retries_disabled(&self) -> bool {
        self.client
            .config()
            .retry_config()
            .map(|retry| retry.max_attempts() == 1)
            .unwrap_or(false)
    }

    /// Runs one physical request with its attempt journaled before it is
    /// sent and its outcome recorded after.
    async fn attempt<T, F>(&self, key: &str, operation: &str, request: F) -> Result<T>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        let Some(journal) = &self.attempts else {
            return request.await;
        };
        let id = journal.begin(&self.did, key, operation).await?;
        let result = request.await;
        let outcome = match &result {
            Ok(_) => AttemptOutcome::Succeeded,
            Err(err) if err.downcast_ref::<Unconfirmed>().is_some() => {
                AttemptOutcome::Ambiguous(err.to_string())
            }
            Err(err) => AttemptOutcome::Failed(err.to_string()),
        };
        journal.resolve(id, outcome).await?;
        result
    }

    fn gen_key(&self) -> String {
        get_random_str()
    }

    fn get_tmp_path(&self, key: &str) -> String {
        format!("tmp/{0}/{1}", self.did, key)
    }

    fn get_stored_path(&self, cid: Cid) -> String {
        format!("blocks/{0}/{1}", self.did, cid)
    }

    fn get_quarantined_path(&self, cid: Cid) -> String {
        format!("quarantine/{0}/{1}", self.did, cid)
    }

    fn put_object_request(&self, key: String, bytes: Vec<u8>) -> PutObjectFluentBuilder {
        self.client
            .put_object()
            .body(ByteStream::from(bytes))
            .bucket(&self.bucket)
            .key(key)
    }

    pub async fn put_temp(&self, bytes: Vec<u8>) -> Result<String> {
        let key = self.gen_key();
        let path = self.get_tmp_path(&key);
        self.attempt(&path, "put", async {
            self.put_object_request(path.clone(), bytes)
                .send()
                .await
                .map_err(classify)?;
            Ok(())
        })
        .await?;
        Ok(key)
    }

    pub async fn put_temp_from_path(&self, path: std::path::PathBuf) -> Result<String> {
        let key = self.gen_key();
        let object = self.get_tmp_path(&key);
        self.attempt(&object, "put", async {
            self.client
                .put_object()
                .body(ByteStream::from_path(path).await?)
                .bucket(&self.bucket)
                .key(object.clone())
                .send()
                .await
                .map_err(classify)?;
            Ok(())
        })
        .await?;
        Ok(key)
    }

    pub async fn make_permanent(&self, key: String, cid: Cid) -> Result<()> {
        let from = self.get_tmp_path(&key);
        let to = self.get_stored_path(cid);
        match self
            .move_object(MoveObject {
                from: from.clone(),
                to,
            })
            .await
        {
            Ok(()) => Ok(()),
            Err(move_err) => {
                if self.has_stored(cid).await.unwrap_or(false) {
                    self.delete_key(from).await
                } else {
                    Err(move_err)
                }
            }
        }
    }

    pub async fn put_permanent(&self, cid: Cid, bytes: Vec<u8>) -> Result<()> {
        let path = self.get_stored_path(cid);
        self.attempt(&path, "put", async {
            self.put_object_request(path.clone(), bytes)
                .send()
                .await
                .map_err(classify)?;
            Ok(())
        })
        .await
    }

    pub async fn quarantine(&self, cid: Cid) -> Result<()> {
        self.move_object(MoveObject {
            from: self.get_stored_path(cid),
            to: self.get_quarantined_path(cid),
        })
        .await
    }

    pub async fn unquarantine(&self, cid: Cid) -> Result<()> {
        match self
            .move_object(MoveObject {
                from: self.get_quarantined_path(cid),
                to: self.get_stored_path(cid),
            })
            .await
        {
            Ok(()) => Ok(()),
            Err(err) => {
                if self.has_preserved(cid).await.unwrap_or(false) {
                    self.copy_object(MoveObject {
                        from: self.get_scan_quarantined_path(cid),
                        to: self.get_stored_path(cid),
                    })
                    .await
                } else {
                    Err(err)
                }
            }
        }
    }

    async fn get_object(&self, cid: Cid) -> Result<ByteStream> {
        let res = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(self.get_stored_path(cid))
            .send()
            .await;
        match res {
            Ok(res) => Ok(res.body),
            Err(SdkError::ServiceError(refused)) => {
                if refused.err().is_no_such_key() || refused.raw().status().as_u16() == 404 {
                    Err(BlobNotFoundError.into())
                } else {
                    Err(anyhow::Error::new(refused.into_err()))
                }
            }
            Err(e) => Err(anyhow::Error::new(e)),
        }
    }

    pub async fn get_bytes(&self, cid: Cid) -> Result<Vec<u8>> {
        let res = self.get_object(cid).await?;
        let bytes = res.collect().await.map(|data| data.into_bytes())?;
        Ok(bytes.to_vec())
    }

    pub async fn get_stream(&self, cid: Cid) -> Result<ByteStream> {
        self.get_object(cid).await
    }

    pub async fn delete(&self, cid: Cid) -> Result<()> {
        self.delete_key(self.get_stored_path(cid)).await
    }

    pub async fn delete_many(&self, cids: Vec<Cid>) -> Result<()> {
        let keys: Vec<String> = cids
            .into_iter()
            .map(|cid| self.get_stored_path(cid))
            .collect();
        self.delete_many_keys(keys).await
    }

    pub async fn has_stored(&self, cid: Cid) -> Result<bool> {
        self.has_key(self.get_stored_path(cid)).await
    }

    pub async fn has_temp(&self, key: String) -> Result<bool> {
        self.has_key(self.get_tmp_path(&key)).await
    }

    /// Every key under `prefix`, across pages.
    pub async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut request = self
                .client
                .list_objects_v2()
                .bucket(&self.bucket)
                .prefix(prefix);
            if let Some(token) = &token {
                request = request.continuation_token(token);
            }
            let page = request.send().await.map_err(classify)?;
            keys.extend(
                page.contents()
                    .iter()
                    .filter_map(|object| object.key().map(str::to_owned)),
            );
            match page.next_continuation_token() {
                Some(next) if page.is_truncated().unwrap_or(false) => token = Some(next.to_owned()),
                _ => return Ok(keys),
            }
        }
    }
    /// One unjournaled delete by physical key; the collector journals the
    /// attempt around it and classifies the answer.
    async fn delete_physical(&self, key: String) -> std::result::Result<(), DeleteError> {
        let sent = self
            .client
            .delete_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
            .map_err(classify);
        match sent {
            Ok(_) => Ok(()),
            Err(err) if err.downcast_ref::<Unconfirmed>().is_some() => {
                Err(DeleteError::Ambiguous(err.to_string()))
            }
            Err(err) => Err(DeleteError::Definitive(err.to_string())),
        }
    }

    /// Whether the object exists. The store answering not-found or forbidden
    /// is an absence: a store answers forbidden for a missing key when the
    /// credentials may not list the bucket. A request that failed any other
    /// way is an error, so that an unreachable store is never mistaken for a
    /// missing object.
    async fn has_key(&self, key: String) -> Result<bool> {
        let res = self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(SdkError::ServiceError(refused))
                if refused.err().is_not_found()
                    || matches!(refused.raw().status().as_u16(), 403 | 404) =>
            {
                Ok(false)
            }
            Err(err) => Err(classify(err)),
        }
    }

    async fn delete_key(&self, key: String) -> Result<()> {
        self.attempt(&key, "delete", async {
            self.client
                .delete_object()
                .bucket(&self.bucket)
                .key(key.clone())
                .send()
                .await
                .map_err(classify)?;
            Ok(())
        })
        .await
    }

    /// Deletes each key as its own journaled attempt: a bulk request
    /// reports failures per key, and a per-key row is what a collector can
    /// reason about.
    async fn delete_many_keys(&self, keys: Vec<String>) -> Result<()> {
        if self.attempts.is_some() {
            for key in keys {
                self.delete_key(key).await?;
            }
            return Ok(());
        }
        let objects: Vec<ObjectIdentifier> = keys
            .into_iter()
            .map(|key| Ok(ObjectIdentifier::builder().key(key).build()?))
            .collect::<Result<Vec<ObjectIdentifier>>>()?;
        let deletes = Delete::builder().set_objects(Some(objects)).build()?;
        self.client
            .delete_objects()
            .bucket(&self.bucket)
            .delete(deletes)
            .send()
            .await
            .map_err(classify)?;
        Ok(())
    }

    async fn copy_object(&self, keys: MoveObject) -> Result<()> {
        let to = keys.to.clone();
        self.attempt(&to, "copy", async {
            self.client
                .copy_object()
                .bucket(&self.bucket)
                .copy_source(format!("{0}/{1}", self.bucket, keys.from))
                .key(keys.to)
                .send()
                .await
                .map_err(classify)?;
            Ok(())
        })
        .await
    }

    async fn move_object(&self, keys: MoveObject) -> Result<()> {
        let from = keys.from.clone();
        self.copy_object(keys).await?;
        self.delete_key(from).await
    }

    pub async fn make_permanent_copy_only(&self, key: String, cid: Cid) -> Result<()> {
        if self.has_stored(cid).await? {
            return Ok(());
        }
        self.copy_object(MoveObject {
            from: self.get_tmp_path(&key),
            to: self.get_stored_path(cid),
        })
        .await
    }

    fn get_scan_quarantined_path(&self, cid: Cid) -> String {
        format!("scan-quarantine/{}/{cid}", self.did)
    }

    pub async fn has_quarantined(&self, cid: Cid) -> Result<bool> {
        self.has_key(self.get_quarantined_path(cid)).await
    }

    pub async fn restore_copy_only(&self, cid: Cid) -> Result<()> {
        if self.has_stored(cid).await? {
            return Ok(());
        }
        match self
            .copy_object(MoveObject {
                from: self.get_quarantined_path(cid),
                to: self.get_stored_path(cid),
            })
            .await
        {
            Ok(()) => Ok(()),
            Err(err) => {
                if self.has_preserved(cid).await.unwrap_or(false) {
                    self.copy_object(MoveObject {
                        from: self.get_scan_quarantined_path(cid),
                        to: self.get_stored_path(cid),
                    })
                    .await
                } else {
                    Err(err)
                }
            }
        }
    }
}

impl BlobStore for S3BlobStore {
    fn namespace_prefixes(&self) -> Vec<String> {
        vec![
            format!("blocks/{}/", self.did),
            format!("tmp/{}/", self.did),
            format!("quarantine/{}/", self.did),
        ]
    }
    fn object_key(&self, kind: ObjectKind, name: &str, generation: u32) -> String {
        let name = crate::blob_generations::generation_name(name, generation);
        match kind {
            ObjectKind::Permanent => format!("blocks/{}/{name}", self.did),
            ObjectKind::Temp => format!("tmp/{}/{name}", self.did),
            ObjectKind::Quarantine => format!("quarantine/{}/{name}", self.did),
            ObjectKind::ScanQuarantine => format!("scan-quarantine/{}/{name}", self.did),
        }
    }
    fn list_objects(&self, prefix: String) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async move { self.list_prefix(&prefix).await })
    }
    fn delete_object(&self, key: String) -> BoxFuture<'_, std::result::Result<(), DeleteError>> {
        Box::pin(async move { self.delete_physical(key).await })
    }
    fn object_exists(&self, key: String) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move { self.has_key(key).await })
    }
    fn object_modified(&self, key: String) -> BoxFuture<'_, Result<DateTime<Utc>>> {
        Box::pin(async move {
            let head = self.client.head_object().bucket(&self.bucket).key(&key);
            let head = head.send().await.map_err(classify)?;
            head.last_modified()
                .and_then(|at| DateTime::from_timestamp(at.secs(), at.subsec_nanos()))
                .with_context(|| format!("{key} has no Last-Modified"))
        })
    }
    fn get_object(&self, key: String) -> BoxFuture<'_, Result<Vec<u8>>> {
        Box::pin(async move {
            let object = self
                .client
                .get_object()
                .bucket(&self.bucket)
                .key(key)
                .send()
                .await
                .map_err(|err| match &err {
                    SdkError::ServiceError(refused)
                        if refused.err().is_no_such_key()
                            || refused.raw().status().as_u16() == 404 =>
                    {
                        BlobNotFoundError.into()
                    }
                    _ => classify(err),
                })?;
            Ok(object.body.collect().await?.into_bytes().to_vec())
        })
    }
    fn put_object(&self, key: String, bytes: Vec<u8>) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.attempt(&key.clone(), "put-object", async {
                self.put_object_request(key.clone(), bytes)
                    .send()
                    .await
                    .map_err(classify)?;
                Ok(())
            })
            .await
        })
    }
    fn copy_object(&self, source: String, target: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            S3BlobStore::copy_object(
                self,
                MoveObject {
                    from: source,
                    to: target,
                },
            )
            .await
        })
    }
    fn move_object(&self, source: String, target: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if !self.has_key(target.clone()).await? {
                S3BlobStore::copy_object(
                    self,
                    MoveObject {
                        from: source.clone(),
                        to: target,
                    },
                )
                .await?;
            }
            self.delete_key(source).await
        })
    }
    fn delete_temp(&self, key: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.delete_key(self.get_tmp_path(&key)).await })
    }
    fn put_temp(&self, bytes: Vec<u8>) -> BoxFuture<'_, Result<String>> {
        Box::pin(S3BlobStore::put_temp(self, bytes))
    }

    fn put_temp_from_path(&self, path: std::path::PathBuf) -> BoxFuture<'_, Result<String>> {
        Box::pin(S3BlobStore::put_temp_from_path(self, path))
    }

    fn make_permanent(&self, key: String, cid: Cid) -> BoxFuture<'_, Result<()>> {
        Box::pin(S3BlobStore::make_permanent(self, key, cid))
    }

    fn put_permanent(&self, cid: Cid, bytes: Vec<u8>) -> BoxFuture<'_, Result<()>> {
        Box::pin(S3BlobStore::put_permanent(self, cid, bytes))
    }

    fn quarantine(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
        Box::pin(S3BlobStore::quarantine(self, cid))
    }

    fn unquarantine(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
        Box::pin(S3BlobStore::unquarantine(self, cid))
    }

    fn get_bytes(&self, cid: Cid) -> BoxFuture<'_, Result<Vec<u8>>> {
        Box::pin(S3BlobStore::get_bytes(self, cid))
    }

    fn get_stream(&self, cid: Cid) -> BoxFuture<'_, Result<ByteStream>> {
        Box::pin(S3BlobStore::get_stream(self, cid))
    }

    fn has_temp(&self, key: String) -> BoxFuture<'_, Result<bool>> {
        Box::pin(S3BlobStore::has_temp(self, key))
    }

    fn has_stored(&self, cid: Cid) -> BoxFuture<'_, Result<bool>> {
        Box::pin(S3BlobStore::has_stored(self, cid))
    }

    fn delete(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
        Box::pin(S3BlobStore::delete(self, cid))
    }

    fn delete_many(&self, cids: Vec<Cid>) -> BoxFuture<'_, Result<()>> {
        Box::pin(S3BlobStore::delete_many(self, cids))
    }

    fn make_permanent_copy_only(&self, key: String, cid: Cid) -> BoxFuture<'_, Result<()>> {
        Box::pin(S3BlobStore::make_permanent_copy_only(self, key, cid))
    }

    fn has_quarantined(&self, cid: Cid) -> BoxFuture<'_, Result<bool>> {
        Box::pin(S3BlobStore::has_quarantined(self, cid))
    }

    fn restore_copy_only(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
        Box::pin(S3BlobStore::restore_copy_only(self, cid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_s3::config::BehaviorVersion;
    use rsky_common::ipld::sha256_to_cid;
    use sha2::{Digest, Sha256};

    fn sdk_config(endpoint: Option<&str>) -> SdkConfig {
        let builder = SdkConfig::builder().behavior_version(BehaviorVersion::latest());
        match endpoint {
            Some(endpoint) => builder.endpoint_url(endpoint).build(),
            None => builder.build(),
        }
    }

    #[test]
    fn did_prefixed_key_layout() {
        let cfg = sdk_config(None);
        let store = S3BlobStore::new(
            "did:example:alice".to_owned(),
            &cfg,
            Some("shared-bucket".to_owned()),
            true,
        );
        assert!(store.path_style());
        assert_eq!(store.bucket, "shared-bucket");
        assert_eq!(store.get_tmp_path("key"), "tmp/did:example:alice/key");
        let cid = sha256_to_cid(Sha256::digest(b"layout").to_vec());
        assert_eq!(
            store.get_stored_path(cid),
            format!("blocks/did:example:alice/{cid}")
        );
        assert_eq!(
            store.get_quarantined_path(cid),
            format!("quarantine/did:example:alice/{cid}")
        );
        let key = store.gen_key();
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn legacy_fallback_uses_did_as_bucket() {
        let cfg = sdk_config(Some("https://nyc3.digitaloceanspaces.com"));
        let store = S3BlobStore::new("did:example:alice".to_owned(), &cfg, None, false);
        assert_eq!(store.bucket, "did:example:alice");
        assert!(!store.path_style());
        assert!(store.retries_disabled());
        assert!(format!("{store:?}").contains("did:example:alice"));
    }

    /// A request against an endpoint that does not answer is journaled as
    /// one failed attempt, never retried behind the journal's back.
    #[tokio::test]
    async fn every_request_is_one_journaled_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let journal = AttemptJournal::open(dir.path().join("attempts.sqlite"), true)
            .await
            .unwrap();
        let cfg = SdkConfig::builder()
            .behavior_version(BehaviorVersion::latest())
            .endpoint_url("http://127.0.0.1:1")
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::SharedCredentialsProvider::new(
                aws_sdk_s3::config::Credentials::new("k", "s", None, None, "test"),
            ))
            .build();
        let store = S3BlobStore::new(
            "did:example:alice".to_owned(),
            &cfg,
            Some("bucket".to_owned()),
            false,
        )
        .with_attempts(journal.clone());
        let cid = sha256_to_cid(Sha256::digest(b"unreachable").to_vec());
        assert!(store
            .put_permanent(cid, b"unreachable".to_vec())
            .await
            .is_err());
        assert!(store.put_temp(b"unreachable".to_vec()).await.is_err());
        assert!(store.delete(cid).await.is_err());
        assert!(store.delete_many(vec![cid]).await.is_err());
        // whether an object exists is unknown, not "no", and nothing is
        // copied on the strength of it
        assert!(store.has_stored(cid).await.is_err());
        assert!(store.has_temp("key".to_owned()).await.is_err());
        assert!(store.has_quarantined(cid).await.is_err());
        assert!(store.restore_copy_only(cid).await.is_err());
        let stored = store.get_stored_path(cid);
        let attempts = journal
            .attempts("did:example:alice", &stored)
            .await
            .unwrap();
        assert_eq!(
            attempts
                .iter()
                .map(|attempt| attempt.operation.as_str())
                .collect::<Vec<_>>(),
            ["put", "delete", "delete"]
        );
        // an endpoint that never answers leaves every attempt unconfirmed:
        // the request may still take effect
        assert!(attempts.iter().all(|attempt| attempt
            .outcome
            .as_deref()
            .unwrap_or("")
            .starts_with("ambiguous")));
        let unresolved = journal.unresolved("did:example:alice").await.unwrap();
        assert_eq!(unresolved.len(), 4, "{unresolved:?}");
        assert!(unresolved.iter().all(|attempt| attempt.is_unresolved()));
        assert_eq!(
            unresolved
                .iter()
                .filter(|attempt| attempt.is_write())
                .count(),
            2
        );
        // the physical-key operations the collector uses
        assert_eq!(
            store.namespace_prefixes(),
            [
                "blocks/did:example:alice/",
                "tmp/did:example:alice/",
                "quarantine/did:example:alice/"
            ]
        );
        assert_eq!(
            store.object_key(ObjectKind::Permanent, "bafy", 1),
            "blocks/did:example:alice/bafy.g1"
        );
        assert_eq!(
            store.object_key(ObjectKind::Temp, "t", 0),
            "tmp/did:example:alice/t"
        );
        assert_eq!(
            store.object_key(ObjectKind::Quarantine, "q", 0),
            "quarantine/did:example:alice/q"
        );
        assert_eq!(
            store.object_key(ObjectKind::ScanQuarantine, "sq", 0),
            "scan-quarantine/did:example:alice/sq"
        );
        assert!(store.list_objects("blocks/".to_owned()).await.is_err());
        assert!(matches!(
            store.delete_object(stored.clone()).await,
            Err(DeleteError::Ambiguous(_))
        ));
        assert!(store.object_exists(stored.clone()).await.is_err());
        assert!(BlobStore::get_object(&store, stored.clone()).await.is_err());
        assert!(store
            .put_object(stored.clone(), b"x".to_vec())
            .await
            .is_err());
        let latest = journal
            .latest("did:example:alice", &stored)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest.operation, "put-object");
        assert!(latest.is_unresolved());
        // without a journal the bulk delete goes out as one request
        let bare = S3BlobStore::new(
            "did:example:alice".to_owned(),
            &cfg,
            Some("b".to_owned()),
            false,
        );
        assert!(bare.delete_many(vec![cid]).await.is_err());
        assert!(bare.make_permanent("k".to_owned(), cid).await.is_err());
        assert!(bare.quarantine(cid).await.is_err());
    }

    #[tokio::test]
    async fn has_key_and_get_object_distinguish_absent_from_errors() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let cfg = SdkConfig::builder()
            .behavior_version(BehaviorVersion::latest())
            .endpoint_url(server.uri())
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::SharedCredentialsProvider::new(
                aws_sdk_s3::config::Credentials::new("k", "s", None, None, "test"),
            ))
            .build();
        let store = S3BlobStore::new(
            "did:example:alice".to_owned(),
            &cfg,
            Some("bucket".to_owned()),
            false,
        );

        Mock::given(method("HEAD"))
            .and(path("/bucket/present"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path("/bucket/missing"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path("/bucket/forbidden"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path("/bucket/broken"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/bucket/missing"))
            .respond_with(
                ResponseTemplate::new(404).set_body_string(
                    "<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>",
                ),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/bucket/present"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"hello".to_vec()))
            .mount(&server)
            .await;

        assert!(store.object_exists("present".to_owned()).await.unwrap());
        assert!(!store.object_exists("missing".to_owned()).await.unwrap());
        assert!(!store.object_exists("forbidden".to_owned()).await.unwrap());
        assert!(store.object_exists("broken".to_owned()).await.is_err());

        Mock::given(method("HEAD"))
            .and(path("/bucket/dated"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Last-Modified", "Wed, 21 Oct 2026 07:28:00 GMT"),
            )
            .mount(&server)
            .await;
        let dated = store.object_modified("dated".to_owned()).await.unwrap();
        assert_eq!(dated.to_rfc3339(), "2026-10-21T07:28:00+00:00");
        let undated = store.object_modified("present".to_owned()).await;
        assert!(undated.unwrap_err().to_string().contains("Last-Modified"));
        assert!(store.object_modified("missing".to_owned()).await.is_err());

        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex("^/bucket/?$"))
            .and(wiremock::matchers::query_param("list-type", "2"))
            .and(wiremock::matchers::query_param(
                "prefix",
                "scan-quarantine/",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListBucketResult><IsTruncated>false</IsTruncated>\
                 <Contents><Key>scan-quarantine/did:example:bob/b</Key></Contents>\
                 <Contents><Key>scan-quarantine/did:example:alice/a1</Key></Contents>\
                 <Contents><Key>scan-quarantine/did:example:alice/a2</Key></Contents>\
                 </ListBucketResult>",
            ))
            .mount(&server)
            .await;
        let shared = crate::config::BlobstoreConfig::S3(crate::config::S3Config {
            bucket: Some("bucket".to_owned()),
            ..Default::default()
        });
        let factory = crate::actor_store::blobstore::BlobstoreFactory::new(shared, cfg.clone());
        assert_eq!(
            factory.scan_quarantine_dids().await.unwrap(),
            Some(vec![
                "did:example:alice".to_owned(),
                "did:example:bob".to_owned()
            ])
        );

        let missing = BlobStore::get_object(&store, "missing".to_owned())
            .await
            .unwrap_err();
        assert!(missing.downcast_ref::<BlobNotFoundError>().is_some());
        assert_eq!(
            BlobStore::get_object(&store, "present".to_owned())
                .await
                .unwrap(),
            b"hello"
        );

        let missing_cid =
            rsky_common::ipld::sha256_to_cid(sha2::Sha256::digest(b"missing-cid").to_vec());
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(format!("{missing_cid}$")))
            .respond_with(
                ResponseTemplate::new(404).set_body_string(
                    "<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>",
                ),
            )
            .mount(&server)
            .await;
        let err = store.get_bytes(missing_cid).await.unwrap_err();
        assert!(err.downcast_ref::<BlobNotFoundError>().is_some());

        let broken_cid =
            rsky_common::ipld::sha256_to_cid(sha2::Sha256::digest(b"broken-cid").to_vec());
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(format!("{broken_cid}$")))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let err = store.get_bytes(broken_cid).await.unwrap_err();
        assert!(err.downcast_ref::<BlobNotFoundError>().is_none());

        // Non-ServiceError (connection refused) propagates without panicking
        let bad_cfg = SdkConfig::builder()
            .behavior_version(BehaviorVersion::latest())
            .endpoint_url("http://127.0.0.1:1")
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::SharedCredentialsProvider::new(
                aws_sdk_s3::config::Credentials::new("k", "s", None, None, "test"),
            ))
            .build();
        let bad_store = S3BlobStore::new(
            "did:example:alice".to_owned(),
            &bad_cfg,
            Some("bucket".to_owned()),
            false,
        );
        assert!(bad_store.get_bytes(broken_cid).await.is_err());

        // BlobStore::copy_object, BlobStore::move_object, and S3BlobStore::make_permanent
        Mock::given(method("HEAD"))
            .and(path("/bucket/move-dst"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/bucket/copy-dst"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<CopyObjectResult><ETag>\"1\"</ETag></CopyObjectResult>"),
            )
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/bucket/move-dst"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<CopyObjectResult><ETag>\"2\"</ETag></CopyObjectResult>"),
            )
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/bucket/move-src"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        BlobStore::copy_object(&store, "copy-src".to_owned(), "copy-dst".to_owned())
            .await
            .unwrap();
        BlobStore::move_object(&store, "move-src".to_owned(), "move-dst".to_owned())
            .await
            .unwrap();

        let ok_cid =
            rsky_common::ipld::sha256_to_cid(sha2::Sha256::digest(b"make-perm-ok").to_vec());
        Mock::given(method("PUT"))
            .and(wiremock::matchers::path_regex(format!("{ok_cid}$")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<CopyObjectResult><ETag>\"3\"</ETag></CopyObjectResult>"),
            )
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex("tmp-ok$"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        store
            .make_permanent("tmp-ok".to_owned(), ok_cid)
            .await
            .unwrap();

        let dup_cid =
            rsky_common::ipld::sha256_to_cid(sha2::Sha256::digest(b"make-perm-dup").to_vec());
        Mock::given(method("PUT"))
            .and(wiremock::matchers::path_regex(format!("{dup_cid}$")))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(wiremock::matchers::path_regex(format!("{dup_cid}$")))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex("tmp-dup$"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        store
            .make_permanent("tmp-dup".to_owned(), dup_cid)
            .await
            .unwrap();

        // S3BlobStore unquarantine & restore_copy_only: quarantine move vs scan-quarantine copy-on-restore
        let q_cid = rsky_common::ipld::sha256_to_cid(sha2::Sha256::digest(b"s3-q").to_vec());
        Mock::given(method("HEAD"))
            .and(wiremock::matchers::path_regex(format!(
                "quarantine/.*/{q_cid}$"
            )))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(wiremock::matchers::path_regex(format!(
                "blocks/.*/{q_cid}$"
            )))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wiremock::matchers::path_regex(format!(
                "blocks/.*/{q_cid}$"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<CopyObjectResult><ETag>\"4\"</ETag></CopyObjectResult>"),
            )
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex(format!(
                "quarantine/.*/{q_cid}$"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        store.restore_copy_only(q_cid).await.unwrap();
        store.unquarantine(q_cid).await.unwrap();

        let sq_cid = rsky_common::ipld::sha256_to_cid(sha2::Sha256::digest(b"s3-sq").to_vec());
        Mock::given(method("HEAD"))
            .and(wiremock::matchers::path_regex(format!(
                "blocks/.*/{sq_cid}$"
            )))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(wiremock::matchers::path_regex(format!(
                "scan-quarantine/.*/{sq_cid}$"
            )))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wiremock::matchers::path_regex(format!(
                "blocks/.*/{sq_cid}$"
            )))
            .and(wiremock::matchers::header_regex(
                "x-amz-copy-source",
                "scan-quarantine",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<CopyObjectResult><ETag>\"5\"</ETag></CopyObjectResult>"),
            )
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wiremock::matchers::path_regex(format!(
                "blocks/.*/{sq_cid}$"
            )))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        store.restore_copy_only(sq_cid).await.unwrap();
        store.unquarantine(sq_cid).await.unwrap();

        let missing_q_cid =
            rsky_common::ipld::sha256_to_cid(sha2::Sha256::digest(b"s3-missing-q").to_vec());
        Mock::given(method("HEAD"))
            .and(wiremock::matchers::path_regex(format!("{missing_q_cid}$")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wiremock::matchers::path_regex(format!("{missing_q_cid}$")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        assert!(store.restore_copy_only(missing_q_cid).await.is_err());
        assert!(store.unquarantine(missing_q_cid).await.is_err());
    }
}
