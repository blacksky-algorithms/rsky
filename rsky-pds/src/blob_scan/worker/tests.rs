use super::*;
use crate::actor_store::blob::apply_write_blobs_in;
use crate::actor_store::ActorStoreTransactor;
use crate::background::BackgroundQueue;
use crate::blob_scan::client::{BlobScanClient, ScanResult};
use crate::blob_scan::queue::{stamp, QueueDepth, ScanQueue};
use crate::config::{ActorStoreConfig, BlobstoreConfig};
use crate::lifecycle::LifecycleStore;
use async_trait::async_trait;
use rsky_common::ipld::sha256_to_cid;
use rsky_lexicon::blob_refs::BlobRef;
use rsky_lexicon::com::atproto::admin::StatusAttr;
use rsky_repo::types::{
    BlobConstraint, PreparedBlobRef, PreparedCreateOrUpdate, PreparedDelete, PreparedWrite,
    WriteOpAction,
};
use secp256k1::{Keypair, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};

const DID: &str = "did:example:alice";
const POST: &str = "at://did:example:alice/app.bsky.feed.post/1";
const IP: &str = "203.0.113.7";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    did: String,
    cid: String,
    mime_type: String,
    caller_ip: Option<String>,
    body: Vec<u8>,
}

type Hook = Box<dyn Fn() + Send + Sync>;

/// A scanner that answers from a script, allowing whatever is not scripted.
struct ScriptedScanner {
    answers: Mutex<VecDeque<Result<ScanResult, ScanClientError>>>,
    seen: Mutex<Vec<Seen>>,
    max_size: u64,
    delay: Duration,
    inflight: AtomicUsize,
    peak: AtomicUsize,
    hook: Mutex<Option<Hook>>,
}

impl ScriptedScanner {
    fn new() -> Arc<Self> {
        Arc::new(ScriptedScanner {
            answers: Mutex::default(),
            seen: Mutex::default(),
            max_size: 1024,
            delay: Duration::ZERO,
            inflight: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            hook: Mutex::default(),
        })
    }

    fn slow(delay: Duration) -> Arc<Self> {
        let mut scanner = Self::new();
        Arc::get_mut(&mut scanner).unwrap().delay = delay;
        scanner
    }

    fn answer(&self, answer: Result<ScanVerdict, ScanClientError>) {
        self.answers
            .lock()
            .unwrap()
            .push_back(answer.map(|verdict| ScanResult {
                scan_id: "scn_1".to_owned(),
                verdict,
            }));
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

#[async_trait]
impl BlobScanClient for ScriptedScanner {
    fn accepts(&self, size: u64) -> bool {
        size <= self.max_size
    }

    async fn scan(
        &self,
        req: &BlobScanRequest,
        body: Bytes,
    ) -> Result<ScanResult, ScanClientError> {
        let inflight = self.inflight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(inflight, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        self.inflight.fetch_sub(1, Ordering::SeqCst);
        self.seen.lock().unwrap().push(Seen {
            did: req.did.clone(),
            cid: req.cid.to_string(),
            mime_type: req.mime_type.clone(),
            caller_ip: req.caller_ip.clone(),
            body: body.to_vec(),
        });
        if let Some(hook) = self.hook.lock().unwrap().as_ref() {
            hook();
        }
        self.answers.lock().unwrap().pop_front().unwrap_or_else(|| {
            Ok(ScanResult {
                scan_id: "scn_0".to_owned(),
                verdict: ScanVerdict::Allow,
            })
        })
    }
}

struct World {
    dir: tempfile::TempDir,
    store: ActorStore,
    blobstores: BlobstoreFactory,
    queue: ScanQueue,
    scanner: Arc<ScriptedScanner>,
    worker: Arc<Scanner>,
}

fn at(now: DateTime<Utc>) -> impl Fn() -> DateTime<Utc> + Clone + Send + 'static {
    move || now
}

fn busy() -> Result<ScanVerdict, ScanClientError> {
    Err(ScanClientError::Transient {
        message: "scanner answered 503".to_owned(),
        retry_after: None,
        rate_limited: false,
    })
}

fn rejection() -> Result<ScanVerdict, ScanClientError> {
    Ok(ScanVerdict::Reject)
}

async fn world_with(scanner: Arc<ScriptedScanner>, max_concurrency: usize) -> World {
    let dir = tempfile::tempdir().unwrap();
    let lifecycle = LifecycleStore::open(dir.path().join("rsky/lifecycle.sqlite"))
        .await
        .unwrap();
    let store = ActorStore::new(
        &ActorStoreConfig {
            directory: dir.path().join("actors").to_string_lossy().to_string(),
            cache_size: 10,
        },
        BackgroundQueue::default(),
        lifecycle,
    );
    let keypair =
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[7; 32]).unwrap());
    store.create(DID, &keypair).await.unwrap();
    let blobstores = BlobstoreFactory::new(
        BlobstoreConfig::Disk {
            location: dir.path().join("blobs").to_string_lossy().to_string(),
            tmp_location: None,
        },
        aws_config::SdkConfig::builder().build(),
    );
    let queue = ScanQueue::open(dir.path().join("rsky/blob-scans.sqlite"))
        .await
        .unwrap();
    let store = store.with_blob_scans(Some(queue.clone()));
    let scans = BlobScans::new(queue.clone(), scanner.clone(), true);
    let worker = Arc::new(Scanner::new(
        scans,
        store.clone(),
        blobstores.clone(),
        max_concurrency,
    ));
    let world = World {
        dir,
        store,
        blobstores,
        queue,
        scanner,
        worker,
    };
    world.alice().await.create_repo(vec![], true).await.unwrap();
    world
}

async fn world() -> World {
    world_with(ScriptedScanner::new(), 4).await
}

fn cid_of(bytes: &[u8]) -> Cid {
    sha256_to_cid(Sha256::digest(bytes).to_vec())
}

fn prepared(blob: &BlobRef) -> PreparedBlobRef {
    PreparedBlobRef {
        cid: blob.get_cid().unwrap(),
        mime_type: blob.get_mime_type().to_string(),
        constraints: BlobConstraint {
            max_size: None,
            accept: None,
        },
    }
}

impl World {
    fn blobstore(&self) -> Arc<dyn BlobStore> {
        self.blobstores.blobstore(DID.to_owned())
    }

    async fn alice(&self) -> ActorStoreTransactor {
        self.store
            .transact(DID.to_owned(), self.blobstore())
            .await
            .unwrap()
    }

    /// What the upload route does: store, queue, register.
    async fn upload(&self, bytes: &[u8]) -> BlobRef {
        let alice = self.alice().await;
        let metadata = alice
            .blob
            .upload_blob_and_get_metadata("image/jpeg".to_owned(), bytes.to_vec())
            .await
            .unwrap();
        let mod_version = alice.blob.moderation_version(metadata.cid).await.unwrap();
        self.worker
            .scans
            .enqueue(DID, &metadata, mod_version, IP)
            .await
            .unwrap();
        alice.blob.track_untethered_blob(metadata).await.unwrap()
    }

    async fn write(&self, writes: Vec<PreparedWrite>) {
        let alice = self.alice().await;
        let promoted = alice
            .blob
            .promote_write_blobs(&writes, false)
            .await
            .unwrap();
        alice
            .blob
            .db
            .tx(move |tx| apply_write_blobs_in(tx, &writes, &promoted, false, &rsky_common::now()))
            .await
            .unwrap();
    }

    async fn post(&self, blob: &BlobRef) {
        self.write(vec![PreparedWrite::Create(PreparedCreateOrUpdate {
            action: WriteOpAction::Create,
            uri: POST.to_owned(),
            cid: blob.get_cid().unwrap(),
            swap_cid: None,
            record: serde_json::from_value(serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "with blob",
                "createdAt": "2023-01-01T00:00:00.000Z",
            }))
            .unwrap(),
            blobs: vec![prepared(blob)],
        })])
        .await;
    }

    async fn delete_post(&self) {
        self.write(vec![PreparedWrite::Delete(PreparedDelete {
            action: WriteOpAction::Delete,
            uri: POST.to_owned(),
            swap_cid: None,
        })])
        .await;
    }

    async fn takedown_ref(&self, cid: Cid) -> Option<String> {
        let alice = self.alice().await;
        alice
            .blob
            .get_blob_takedown_status(cid)
            .await
            .unwrap()
            .and_then(|status| status.r#ref)
    }

    async fn served(&self, cid: Cid) -> bool {
        self.alice().await.blob.get_blob(cid).await.is_ok()
    }

    async fn depth(&self) -> (i64, i64) {
        let QueueDepth { pending, failed } = self.queue.depth().await.unwrap();
        (pending, failed)
    }
}

#[tokio::test]
async fn a_clean_blob_is_scanned_once_and_forgotten() {
    let w = world().await;
    let blob = w.upload(b"a clean jpeg").await;
    let cid = blob.get_cid().unwrap();
    w.post(&blob).await;
    assert_eq!(w.depth().await, (1, 0));

    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(
        w.scanner.seen(),
        vec![Seen {
            did: DID.to_owned(),
            cid: cid.to_string(),
            mime_type: "image/jpeg".to_owned(),
            caller_ip: Some(IP.to_owned()),
            body: b"a clean jpeg".to_vec(),
        }]
    );
    assert_eq!(w.depth().await, (0, 0));
    assert_eq!(w.takedown_ref(cid).await, None);
    assert!(w.served(cid).await);
    assert_eq!(w.worker.pass().await.unwrap(), 0);
    assert_eq!(w.scanner.seen().len(), 1);
}

#[tokio::test]
async fn a_blob_the_scanner_skips_is_forgotten_and_stays_served() {
    let w = world().await;
    w.scanner.answer(Ok(ScanVerdict::Skipped));
    let blob = w.upload(b"plain text").await;
    let cid = blob.get_cid().unwrap();
    w.post(&blob).await;
    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.depth().await, (0, 0));
    assert!(w.served(cid).await);
}

#[tokio::test]
async fn a_rejected_upload_no_record_names_is_quarantined_from_temporary_storage() {
    let w = world().await;
    w.scanner.answer(rejection());
    let cid = w.upload(b"untethered match").await.get_cid().unwrap();
    assert!(w.scanner.seen().is_empty());

    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.takedown_ref(cid).await.as_deref(), Some("scn_1"));
    let blobstore = w.blobstore();
    assert!(blobstore.has_preserved(cid).await.unwrap());
    assert!(!blobstore.has_stored(cid).await.unwrap());
    assert_eq!(
        blobstore
            .list_objects(blobstore.object_key(ObjectKind::Temp, "", 0))
            .await
            .unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(w.depth().await, (0, 0));

    // the same content cannot be uploaded or posted again
    let alice = w.alice().await;
    let again = alice
        .blob
        .upload_blob_and_get_metadata("image/jpeg".to_owned(), b"untethered match".to_vec())
        .await
        .unwrap();
    assert!(alice.blob.track_untethered_blob(again).await.is_err());
}

#[tokio::test]
async fn a_rejected_upload_that_was_never_registered_is_quarantined_too() {
    let w = world().await;
    w.scanner.answer(rejection());
    let alice = w.alice().await;
    let metadata = alice
        .blob
        .upload_blob_and_get_metadata("image/jpeg".to_owned(), b"stored, then a crash".to_vec())
        .await
        .unwrap();
    let cid = metadata.cid;
    w.worker.scans.enqueue(DID, &metadata, 0, IP).await.unwrap();
    drop(alice);

    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.takedown_ref(cid).await.as_deref(), Some("scn_1"));
    let blobstore = w.blobstore();
    assert!(blobstore.has_preserved(cid).await.unwrap());
    assert!(!blobstore.has_temp(metadata.temp_key).await.unwrap());
    assert_eq!(w.depth().await, (0, 0));
}

#[tokio::test]
async fn a_rejected_blob_in_a_record_is_quarantined_from_permanent_storage() {
    let w = world().await;
    w.scanner.answer(rejection());
    let blob = w.upload(b"posted match").await;
    let cid = blob.get_cid().unwrap();
    w.post(&blob).await;
    assert!(w.served(cid).await);

    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.scanner.seen()[0].body, b"posted match");
    assert!(!w.served(cid).await);
    assert_eq!(w.takedown_ref(cid).await.as_deref(), Some("scn_1"));
    assert!(w.blobstore().has_preserved(cid).await.unwrap());
    assert!(!w.blobstore().has_stored(cid).await.unwrap());
    assert_eq!(w.depth().await, (0, 0));

    // deleting the post does not lift the takedown
    w.delete_post().await;
    assert_eq!(w.takedown_ref(cid).await.as_deref(), Some("scn_1"));
}

#[tokio::test]
async fn a_blob_whose_record_was_deleted_mid_scan_is_still_taken_down() {
    let w = world().await;
    let blob = w.upload(b"deleted mid scan").await;
    let cid = blob.get_cid().unwrap();
    w.post(&blob).await;
    w.scanner.answer(rejection());
    // the post is deleted after the scanner read the bytes
    let location = w.store.get_location(DID).unwrap();
    *w.scanner.hook.lock().unwrap() = Some(Box::new(move || {
        let conn = rusqlite::Connection::open(&location.db_location).unwrap();
        conn.execute("DELETE FROM record_blob", []).unwrap();
        conn.execute("DELETE FROM blob", []).unwrap();
    }));

    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.takedown_ref(cid).await.as_deref(), Some("scn_1"));
    assert!(w.blobstore().has_preserved(cid).await.unwrap());
    assert_eq!(w.depth().await, (0, 0));
    let alice = w.alice().await;
    let again = alice
        .blob
        .upload_blob_and_get_metadata("image/jpeg".to_owned(), b"deleted mid scan".to_vec())
        .await
        .unwrap();
    let refused = alice.blob.track_untethered_blob(again).await.unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Blob has been takendown, cannot re-upload"
    );
}

#[tokio::test]
async fn a_late_rejection_does_not_override_a_moderators_reversal() {
    let w = world().await;
    let blob = w.upload(b"false positive").await;
    let cid = blob.get_cid().unwrap();
    w.post(&blob).await;
    for applied in [true, false] {
        w.alice()
            .await
            .blob
            .update_blob_takedown_status(
                cid,
                StatusAttr {
                    applied,
                    r#ref: None,
                },
            )
            .await
            .unwrap();
    }
    w.scanner.answer(rejection());

    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.scanner.seen().len(), 1);
    assert_eq!(w.takedown_ref(cid).await, None);
    assert!(w.served(cid).await);
    assert!(!w.blobstore().has_preserved(cid).await.unwrap());
    assert_eq!(w.depth().await, (0, 0));
}

#[tokio::test]
async fn a_busy_scanner_is_asked_again_when_it_said_to() {
    let w = world().await;
    w.scanner.answer(Err(ScanClientError::Transient {
        message: "scanner answered 429".to_owned(),
        retry_after: Some(Duration::from_secs(120)),
        rate_limited: true,
    }));
    w.scanner.answer(Err(ScanClientError::Transient {
        message: "scanner answered 503".to_owned(),
        retry_after: None,
        rate_limited: false,
    }));
    w.scanner.answer(rejection());
    let blob = w.upload(b"scanned on the third attempt").await;
    let cid = blob.get_cid().unwrap();
    w.post(&blob).await;
    let queued = Utc::now();

    assert_eq!(w.worker.pass_at(at(queued)).await.unwrap(), 1);
    assert_eq!(w.depth().await, (1, 0));
    assert!(w.served(cid).await, "served until a scan rejects it");
    // not before the two minutes the scanner asked for
    assert_eq!(
        w.worker
            .pass_at(at(queued + chrono::Duration::seconds(119)))
            .await
            .unwrap(),
        0
    );
    let second = queued + chrono::Duration::seconds(120);
    assert_eq!(w.worker.pass_at(at(second)).await.unwrap(), 1);
    // the second failure named no delay: one attempt was made, so ten seconds
    assert_eq!(
        w.worker
            .pass_at(at(second + chrono::Duration::seconds(9)))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        w.worker
            .pass_at(at(second + chrono::Duration::seconds(10)))
            .await
            .unwrap(),
        1
    );
    assert_eq!(w.scanner.seen().len(), 3);
    assert_eq!(w.depth().await, (0, 0));
    assert!(!w.served(cid).await);
    assert_eq!(w.takedown_ref(cid).await.as_deref(), Some("scn_1"));
}

#[test]
fn retries_back_off_to_a_ceiling() {
    let seconds = |attempts| retry_delay(attempts, None).as_secs();
    assert_eq!(
        [0, 1, 2, 3, 7, 8, 40].map(seconds),
        [5, 10, 20, 40, 640, 900, 900]
    );
    // the scanner can lengthen the wait, never shorten it
    assert_eq!(
        retry_delay(9, Some(Duration::from_secs(3))),
        Duration::from_secs(900)
    );
    assert_eq!(
        retry_delay(0, Some(Duration::from_secs(120))),
        Duration::from_secs(120)
    );
    assert_eq!(
        retry_delay(0, Some(Duration::from_secs(86_400))),
        Duration::from_secs(3600)
    );
    assert_eq!(retry_delay(0, Some(Duration::ZERO)), Duration::from_secs(5));
}

#[tokio::test]
async fn a_refused_scan_is_kept_as_failed_and_not_attempted_again() {
    let w = world().await;
    w.scanner.answer(Err(ScanClientError::Permanent(
        "scanner answered 401".into(),
    )));
    let blob = w.upload(b"never scanned").await;
    let cid = blob.get_cid().unwrap();
    w.post(&blob).await;

    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.depth().await, (0, 1));
    assert_eq!(
        w.worker
            .pass_at(at(Utc::now() + chrono::Duration::days(30)))
            .await
            .unwrap(),
        0
    );
    assert!(w.served(cid).await);
    // uploading it again asks the scanner again
    w.upload(b"never scanned").await;
    assert_eq!(w.depth().await, (1, 0));
    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.depth().await, (0, 0));
}

#[tokio::test]
async fn a_blob_removed_before_its_scan_is_forgotten_without_asking() {
    let w = world().await;
    let cid = w.upload(b"gone before the scan").await.get_cid().unwrap();
    let blobstore = w.blobstore();
    for key in blobstore
        .list_objects(blobstore.object_key(ObjectKind::Temp, "", 0))
        .await
        .unwrap()
    {
        blobstore.delete_object(key).await.unwrap();
    }
    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert!(w.scanner.seen().is_empty());
    assert_eq!(w.depth().await, (0, 0));
    assert_eq!(w.takedown_ref(cid).await, None);

    // a row that names no blob at all is refused rather than retried
    let unreadable = ScanJob {
        did: DID.to_owned(),
        cid: "not-a-cid".to_owned(),
        temp_key: None,
        mime_type: "image/jpeg".to_owned(),
        size: 1,
        mod_version: 0,
        attempts: 0,
        caller_ip: None,
        uploaded_at: stamp(Utc::now()),
        queued_at: stamp(Utc::now()),
    };
    w.queue.enqueue(unreadable).await.unwrap();
    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.depth().await, (0, 1));
}

#[tokio::test]
async fn a_rejection_for_a_deleted_account_is_dropped() {
    let w = world().await;
    w.scanner.answer(rejection());
    w.upload(b"account deleted mid scan").await;
    let store = w.store.clone();
    let location = store.get_location(DID).unwrap();
    *w.scanner.hook.lock().unwrap() = Some(Box::new(move || {
        std::fs::remove_file(&location.db_location).unwrap();
    }));
    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.scanner.seen().len(), 1);
    assert_eq!(w.depth().await, (0, 0));
}

#[tokio::test]
async fn a_rejection_that_cannot_be_applied_yet_is_retried() {
    let w = world().await;
    w.scanner.answer(rejection());
    w.scanner.answer(rejection());
    let blob = w.upload(b"store closed to writes").await;
    let cid = blob.get_cid().unwrap();
    w.post(&blob).await;
    let closed = Arc::new(Scanner::new(
        w.worker.scans.clone(),
        w.store.clone().with_read_only(true),
        w.blobstores.clone(),
        1,
    ));
    let now = Utc::now();
    assert_eq!(closed.pass_at(at(now)).await.unwrap(), 1);
    assert_eq!(w.depth().await, (1, 0));
    assert_eq!(w.takedown_ref(cid).await, None);

    assert_eq!(
        w.worker
            .pass_at(at(now + chrono::Duration::seconds(5)))
            .await
            .unwrap(),
        1
    );
    assert_eq!(w.takedown_ref(cid).await.as_deref(), Some("scn_1"));
    assert_eq!(w.depth().await, (0, 0));
}

#[tokio::test]
async fn a_blob_too_large_for_the_scanner_is_not_queued() {
    let w = world().await;
    let alice = w.alice().await;
    let large = alice
        .blob
        .upload_blob_and_get_metadata("image/jpeg".to_owned(), vec![7; 1025])
        .await
        .unwrap();
    w.worker.scans.enqueue(DID, &large, 0, IP).await.unwrap();
    assert_eq!(w.depth().await, (0, 0));

    // an address that is not one, or that is not to be forwarded, is left out
    let small = alice
        .blob
        .upload_blob_and_get_metadata("image/jpeg".to_owned(), vec![7; 1024])
        .await
        .unwrap();
    w.worker.scans.enqueue(DID, &small, 0, "").await.unwrap();
    assert_eq!(w.queue.due(Utc::now(), 1).await.unwrap()[0].caller_ip, None);
    let private = BlobScans::new(w.queue.clone(), w.scanner.clone(), false);
    let job = private.enqueue(DID, &small, 0, IP).await.unwrap().unwrap();
    assert_eq!(w.queue.due(Utc::now(), 1).await.unwrap()[0].caller_ip, None);
    // withdrawing an upload that a later one replaced leaves the later one
    let mut earlier = job.clone();
    earlier.temp_key = Some("replaced".to_owned());
    private.withdraw(&earlier).await;
    assert_eq!(w.depth().await, (1, 0));
    private.withdraw(&job).await;
    assert_eq!(w.depth().await, (0, 0));
    assert_eq!(cid_of(&[7; 1024]), small.cid);
}

#[tokio::test]
async fn no_more_scans_run_at_once_than_the_worker_allows() {
    let w = world_with(ScriptedScanner::slow(Duration::from_millis(40)), 2).await;
    for n in 0..7u8 {
        w.upload(&[n; 16]).await;
    }
    assert_eq!(w.worker.pass().await.unwrap(), 7);
    assert_eq!(w.scanner.seen().len(), 7);
    assert_eq!(w.scanner.peak.load(Ordering::SeqCst), 2);
    assert_eq!(w.depth().await, (0, 0));
}

#[tokio::test]
async fn a_pass_that_cannot_settle_its_jobs_stops_with_an_error() {
    let w = world().await;
    w.upload(b"queue lost mid scan").await;
    let path = w.dir.path().join("rsky/blob-scans.sqlite");
    *w.scanner.hook.lock().unwrap() = Some(Box::new(move || {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("DROP TABLE blob_scan_job", []).unwrap();
    }));
    assert!(w.worker.pass().await.is_err());
    assert_eq!(w.scanner.seen().len(), 1);
    assert!(w.worker.pass().await.is_err());
    assert_eq!(w.scanner.seen().len(), 1);
}

#[tokio::test]
async fn a_started_worker_scans_what_is_queued_and_stops_when_told() {
    let w = world().await;
    let World {
        dir: _dir,
        store,
        blobstores,
        queue,
        scanner,
        worker,
    } = w;
    let scans = worker.scans.clone();
    drop(worker);
    let running = Scanner::new(scans.clone(), store.clone(), blobstores.clone(), 2).spawn();

    let alice = store
        .transact(DID.to_owned(), blobstores.blobstore(DID.to_owned()))
        .await
        .unwrap();
    let metadata = alice
        .blob
        .upload_blob_and_get_metadata("image/jpeg".to_owned(), b"woken by the upload".to_vec())
        .await
        .unwrap();
    scans.enqueue(DID, &metadata, 0, IP).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while scanner.seen().is_empty() || queue.depth().await.unwrap().pending > 0 {
        assert!(
            Instant::now() < deadline,
            "the worker never scanned the upload"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(running.stop(STOP_GRACE).await);
    assert!(running.stop(STOP_GRACE).await);

    // a worker held up by a scan in flight is abandoned after the grace
    let stuck = ScriptedScanner::slow(Duration::from_secs(30));
    let slow_scans = BlobScans::new(queue.clone(), stuck.clone(), true);
    slow_scans.enqueue(DID, &metadata, 0, IP).await.unwrap();
    let running = Scanner::new(slow_scans, store, blobstores, 1).spawn();
    while stuck.inflight.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the worker never started the scan"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!running.stop(Duration::from_millis(50)).await);
    assert_eq!(queue.depth().await.unwrap().pending, 1);
    drop(running);
}

#[tokio::test]
async fn a_worker_sweeps_for_retries_that_came_due() {
    let w = world().await;
    w.upload(b"swept").await;
    let worker = w.worker.clone();
    let stop = worker.stop.clone();
    let run = tokio::spawn(worker.run(Duration::from_millis(20)));
    let deadline = Instant::now() + Duration::from_secs(10);
    while w.scanner.seen().is_empty() {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // with nothing to wake it, the next read of the queue is the sweep
    let job = ScanJob {
        did: DID.to_owned(),
        cid: cid_of(b"swept").to_string(),
        temp_key: None,
        mime_type: "image/jpeg".to_owned(),
        size: 5,
        mod_version: 0,
        attempts: 0,
        caller_ip: None,
        uploaded_at: stamp(Utc::now()),
        queued_at: stamp(Utc::now()),
    };
    w.queue.enqueue(job).await.unwrap();
    while w.depth().await.0 > 0 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stop.cancel();
    run.await.unwrap();
}

#[tokio::test]
async fn a_blob_the_scanner_never_answers_for_is_given_up_on() {
    let w = world().await;
    for _ in 0..3 {
        w.scanner.answer(busy());
    }
    let cid = w.upload(b"poison").await.get_cid().unwrap();
    let uploaded = Utc::now();
    assert_eq!(w.worker.pass_at(at(uploaded)).await.unwrap(), 1);
    assert_eq!(w.depth().await, (1, 0));
    // still retried a day later, given up on after three
    let day = chrono::Duration::days(1);
    assert_eq!(w.worker.pass_at(at(uploaded + day)).await.unwrap(), 1);
    assert_eq!(w.depth().await, (1, 0));
    assert_eq!(w.worker.pass_at(at(uploaded + day * 4)).await.unwrap(), 1);
    assert_eq!(w.depth().await, (0, 1));
    assert_eq!(w.scanner.seen().len(), 3);
    assert_eq!(w.takedown_ref(cid).await, None);

    let mut worn = ScanJob {
        did: DID.to_owned(),
        cid: cid.to_string(),
        temp_key: None,
        mime_type: "image/jpeg".to_owned(),
        size: 6,
        mod_version: 0,
        attempts: 299,
        caller_ip: None,
        uploaded_at: "not a time".to_owned(),
        queued_at: "not a time".to_owned(),
    };
    assert!(given_up(&worn, Utc::now()));
    worn.attempts = 298;
    assert!(!given_up(&worn, Utc::now()));
}

#[tokio::test]
async fn a_deleted_post_does_not_take_its_blob_out_of_the_scan() {
    let w = world().await;
    w.scanner.answer(rejection());
    let blob = w.upload(b"posted then deleted at once").await;
    let cid = blob.get_cid().unwrap();
    w.post(&blob).await;
    w.delete_post().await;
    let held = w.store.clone().with_blob_scans(Some(w.queue.clone()));
    held.queue_blob_work(DID, w.blobstore());
    held.background_queue.process_all().await;
    assert!(
        w.blobstore().has_stored(cid).await.unwrap(),
        "kept for the scan"
    );

    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.scanner.seen()[0].body, b"posted then deleted at once");
    assert_eq!(w.takedown_ref(cid).await.as_deref(), Some("scn_1"));
    assert!(w.blobstore().has_preserved(cid).await.unwrap());

    // a clean blob's deletion goes ahead once its scan is settled
    let clean = w.upload(b"clean then deleted").await;
    let clean_cid = clean.get_cid().unwrap();
    w.post(&clean).await;
    w.delete_post().await;
    held.queue_blob_work(DID, w.blobstore());
    held.background_queue.process_all().await;
    assert!(w.blobstore().has_stored(clean_cid).await.unwrap());
    let holding = Arc::new(Scanner::new(
        w.worker.scans.clone(),
        held.clone(),
        w.blobstores.clone(),
        1,
    ));
    assert_eq!(holding.pass().await.unwrap(), 1);
    held.background_queue.process_all().await;
    assert!(!w.blobstore().has_stored(clean_cid).await.unwrap());
}

#[tokio::test]
async fn uploading_the_same_content_again_keeps_one_copy_and_one_scan() {
    let w = world().await;
    let temp_objects = || async {
        let blobstore = w.blobstore();
        blobstore
            .list_objects(blobstore.object_key(ObjectKind::Temp, "", 0))
            .await
            .unwrap()
            .len()
    };
    let cid = w.upload(b"uploaded twice").await.get_cid().unwrap();
    w.upload(b"uploaded twice").await;
    assert_eq!(temp_objects().await, 1);
    assert_eq!(w.depth().await, (1, 0));
    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.scanner.seen()[0].body, b"uploaded twice");

    // a copy of a blob that is already permanent is not kept either, and
    // its scan reads the permanent object
    let blob = w.upload(b"uploaded twice").await;
    w.post(&blob).await;
    assert_eq!(w.worker.pass().await.unwrap(), 1);
    w.upload(b"uploaded twice").await;
    assert_eq!(temp_objects().await, 0);
    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.scanner.seen().len(), 3);
    assert!(w.served(cid).await);

    // a job that names a copy since replaced reads the one registered now
    let again = w
        .upload(b"replaced before the scan")
        .await
        .get_cid()
        .unwrap();
    let mut stale = w.queue.due(Utc::now(), 1).await.unwrap().remove(0);
    w.queue.complete(&stale).await.unwrap();
    stale.temp_key = Some("replaced".to_owned());
    w.queue.enqueue(stale).await.unwrap();
    assert_eq!(w.worker.pass().await.unwrap(), 1);
    assert_eq!(w.scanner.seen()[3].body, b"replaced before the scan");
    assert_eq!(w.takedown_ref(again).await, None);
}

#[tokio::test]
async fn worker_propagates_read_errors_and_logs_failed_passes() {
    assert!(present(Err(anyhow::anyhow!("boom"))).is_err());

    let w = world().await;
    w.upload(b"will fail on broken queue").await;

    let queue_path = w.dir.path().join("rsky/blob-scans.sqlite");
    let conn = rusqlite::Connection::open(&queue_path).unwrap();
    conn.execute("DROP TABLE blob_scan_job", []).unwrap();
    drop(conn);

    // pass() fails when the queue table is missing, and run() logs it without panicking
    assert!(w.worker.pass().await.is_err());
    let running = Scanner::new(
        w.worker.scans.clone(),
        w.store.clone(),
        w.blobstores.clone(),
        1,
    )
    .spawn();
    tokio::time::sleep(Duration::from_millis(50)).await;
    running.stop(Duration::from_secs(2)).await;

    // pass_at() surfaces a task settlement failure (Some(error) => Err(error))
    let w2 = world().await;
    w2.upload(b"breaks during settlement").await;
    let queue_path2 = w2.dir.path().join("rsky/blob-scans.sqlite");
    let drop_during_scan = Arc::new(DropQueueScanner {
        queue_path: queue_path2,
    });
    let scans2 = BlobScans::new(w2.queue.clone(), drop_during_scan, false);
    let worker2 = Arc::new(Scanner::new(
        scans2,
        w2.store.clone(),
        w2.blobstores.clone(),
        1,
    ));
    assert!(worker2.pass().await.is_err());
}

struct DropQueueScanner {
    queue_path: std::path::PathBuf,
}

#[async_trait]
impl BlobScanClient for DropQueueScanner {
    fn accepts(&self, _size: u64) -> bool {
        true
    }

    async fn scan(
        &self,
        _req: &BlobScanRequest,
        _body: Bytes,
    ) -> std::result::Result<ScanResult, ScanClientError> {
        let conn = rusqlite::Connection::open(&self.queue_path).unwrap();
        let _ = conn.execute("DROP TABLE blob_scan_job", []);
        Ok(ScanResult {
            scan_id: "scn-drop".to_owned(),
            verdict: ScanVerdict::Allow,
        })
    }
}

#[tokio::test]
async fn circuit_breaker_pauses_queue_drain_on_outage_and_probes_after_cooldown() {
    let w = world_with(ScriptedScanner::new(), 1).await;
    for i in 0..7u8 {
        let payload = vec![i + 1; 8];
        let _ = w.upload(&payload).await;
    }

    for _ in 0..5 {
        w.scanner
            .answer(Err(ScanClientError::transient("503 down")));
    }

    let offset_secs = Arc::new(AtomicUsize::new(0));
    let clock_fn = {
        let offset_secs = offset_secs.clone();
        move || Utc::now() + chrono::Duration::seconds(offset_secs.load(Ordering::SeqCst) as i64)
    };

    // With concurrency=1, after 5 consecutive scanner failures the breaker opens
    // mid-batch and stops reading the remaining 2 blobs from storage.
    let first = w.worker.pass_at(clock_fn.clone()).await.unwrap();
    assert_eq!(first, 5);

    // 10s later (within 60s cooldown): breaker is open so zero jobs are read/sent.
    offset_secs.store(10, Ordering::SeqCst);
    assert_eq!(w.worker.pass_at(clock_fn.clone()).await.unwrap(), 0);

    // 70s later (past cooldown): half-open probes 1 job, which succeeds and closes
    // the breaker, allowing all remaining queued jobs to drain.
    offset_secs.store(70, Ordering::SeqCst);
    let drained = w.worker.pass_at(clock_fn).await.unwrap();
    assert_eq!(drained, 7);
    assert_eq!(w.queue.depth().await.unwrap().pending, 0);
}

#[test]
fn a_failed_probe_keeps_the_breaker_open_until_a_scan_succeeds() {
    let mut breaker = CircuitBreaker::default();
    let now = Utc::now();
    for _ in 0..CIRCUIT_BREAKER_THRESHOLD {
        breaker.record_scanner_failure(now);
    }
    let probe = now + CIRCUIT_BREAKER_PROBE_INTERVAL;
    assert_eq!(breaker.poll(probe), BreakerState::HalfOpen);
    breaker.record_scanner_failure(probe);
    assert_eq!(breaker.poll(probe), BreakerState::Open);
    breaker.record_success();
    assert_eq!(breaker.poll(probe), BreakerState::Closed);
}

#[tokio::test]
async fn temp_read_error_falls_back_to_permanent_storage() {
    use crate::actor_store::blobstore::BlobStore;
    use futures::future::BoxFuture;

    struct ForbiddenTempStore {
        inner: Arc<dyn BlobStore>,
    }

    impl BlobStore for ForbiddenTempStore {
        fn put_temp(&self, bytes: Vec<u8>) -> BoxFuture<'_, Result<String>> {
            self.inner.put_temp(bytes)
        }
        fn make_permanent(&self, key: String, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.make_permanent(key, cid)
        }
        fn put_permanent(&self, cid: Cid, bytes: Vec<u8>) -> BoxFuture<'_, Result<()>> {
            self.inner.put_permanent(cid, bytes)
        }
        fn quarantine(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.quarantine(cid)
        }
        fn unquarantine(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.unquarantine(cid)
        }
        fn get_bytes(&self, cid: Cid) -> BoxFuture<'_, Result<Vec<u8>>> {
            self.inner.get_bytes(cid)
        }
        fn get_stream(
            &self,
            cid: Cid,
        ) -> BoxFuture<'_, Result<aws_sdk_s3::primitives::ByteStream>> {
            self.inner.get_stream(cid)
        }
        fn has_temp(&self, key: String) -> BoxFuture<'_, Result<bool>> {
            self.inner.has_temp(key)
        }
        fn has_stored(&self, cid: Cid) -> BoxFuture<'_, Result<bool>> {
            self.inner.has_stored(cid)
        }
        fn delete(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.delete(cid)
        }
        fn delete_many(&self, cids: Vec<Cid>) -> BoxFuture<'_, Result<()>> {
            self.inner.delete_many(cids)
        }
        fn make_permanent_copy_only(&self, key: String, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.make_permanent_copy_only(key, cid)
        }
        fn has_quarantined(&self, cid: Cid) -> BoxFuture<'_, Result<bool>> {
            self.inner.has_quarantined(cid)
        }
        fn restore_copy_only(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.restore_copy_only(cid)
        }
        fn object_key(&self, kind: ObjectKind, id: &str, generation: u32) -> String {
            self.inner.object_key(kind, id, generation)
        }
        fn get_object(&self, _key: String) -> BoxFuture<'_, Result<Vec<u8>>> {
            Box::pin(async { anyhow::bail!("403 Forbidden") })
        }
    }

    let w = world().await;
    let payload = b"promoted-blob".to_vec();
    let blob = w.upload(&payload).await;
    let cid = blob.get_cid().unwrap();
    let real_store = w.blobstore();
    real_store
        .put_permanent(cid, payload.clone())
        .await
        .unwrap();

    let wrapped: Arc<dyn BlobStore> = Arc::new(ForbiddenTempStore { inner: real_store });
    let job = w.queue.due(Utc::now(), 1).await.unwrap().pop().unwrap();
    let read = w.worker.read(&wrapped, &job, cid).await.unwrap();
    assert_eq!(read, Some(payload));
}

#[tokio::test]
async fn deleted_actor_blobs_are_quarantined_on_reject_and_cleaned_on_allow() {
    let w = world_with(ScriptedScanner::new(), 1).await;
    let bad = b"bad-before-delete".to_vec();
    let ok = b"ok-before-delete".to_vec();
    let bad_cid = w.upload(&bad).await.get_cid().unwrap();
    let ok_cid = w.upload(&ok).await.get_cid().unwrap();

    // Actor deletes their account while both scans are still pending.
    w.store.destroy(DID, w.blobstore()).await.unwrap();
    assert!(!w.store.exists(DID).await.unwrap());

    // First scan rejects, second scan allows.
    w.scanner.answer(Ok(ScanVerdict::Reject));
    w.scanner.answer(Ok(ScanVerdict::Allow));

    w.worker.pass().await.unwrap();
    assert_eq!(w.queue.depth().await.unwrap().pending, 0);

    let store = w.blobstore();
    // Rejected blob is still quarantined for preservation.
    assert!(store.has_preserved(bad_cid).await.unwrap());
    // Clean blob is cleaned up with zero leak.
    assert!(!store.has_stored(ok_cid).await.unwrap());
    assert!(!store.has_preserved(ok_cid).await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_paths_for_worker_and_blob_deletion() {
    use aws_sdk_s3::primitives::ByteStream;
    use futures::future::BoxFuture;

    struct FailingDeleteAndGetStore {
        inner: Arc<dyn BlobStore>,
        fail_get_bytes: bool,
        fail_deletes: bool,
    }

    impl BlobStore for FailingDeleteAndGetStore {
        fn put_temp(&self, bytes: Vec<u8>) -> BoxFuture<'_, Result<String>> {
            self.inner.put_temp(bytes)
        }
        fn put_temp_from_path(&self, path: std::path::PathBuf) -> BoxFuture<'_, Result<String>> {
            self.inner.put_temp_from_path(path)
        }
        fn make_permanent(&self, key: String, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.make_permanent(key, cid)
        }
        fn put_permanent(&self, cid: Cid, bytes: Vec<u8>) -> BoxFuture<'_, Result<()>> {
            self.inner.put_permanent(cid, bytes)
        }
        fn quarantine(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.quarantine(cid)
        }
        fn unquarantine(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.unquarantine(cid)
        }
        fn get_bytes(&self, cid: Cid) -> BoxFuture<'_, Result<Vec<u8>>> {
            if self.fail_get_bytes {
                Box::pin(async { anyhow::bail!("500 storage error") })
            } else {
                self.inner.get_bytes(cid)
            }
        }
        fn get_stream(&self, cid: Cid) -> BoxFuture<'_, Result<ByteStream>> {
            self.inner.get_stream(cid)
        }
        fn has_temp(&self, key: String) -> BoxFuture<'_, Result<bool>> {
            self.inner.has_temp(key)
        }
        fn has_stored(&self, cid: Cid) -> BoxFuture<'_, Result<bool>> {
            self.inner.has_stored(cid)
        }
        fn delete(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
            if self.fail_deletes {
                Box::pin(async { anyhow::bail!("delete failed") })
            } else {
                self.inner.delete(cid)
            }
        }
        fn delete_temp(&self, key: String) -> BoxFuture<'_, Result<()>> {
            if self.fail_deletes {
                Box::pin(async { anyhow::bail!("delete_temp failed") })
            } else {
                self.inner.delete_temp(key)
            }
        }
        fn delete_many(&self, cids: Vec<Cid>) -> BoxFuture<'_, Result<()>> {
            self.inner.delete_many(cids)
        }
        fn make_permanent_copy_only(&self, key: String, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.make_permanent_copy_only(key, cid)
        }
        fn has_quarantined(&self, cid: Cid) -> BoxFuture<'_, Result<bool>> {
            self.inner.has_quarantined(cid)
        }
        fn restore_copy_only(&self, cid: Cid) -> BoxFuture<'_, Result<()>> {
            self.inner.restore_copy_only(cid)
        }
        fn object_key(&self, kind: ObjectKind, id: &str, generation: u32) -> String {
            self.inner.object_key(kind, id, generation)
        }
        fn get_object(&self, _key: String) -> BoxFuture<'_, Result<Vec<u8>>> {
            Box::pin(async { anyhow::bail!("403 temp forbidden") })
        }
    }

    // 1. ActorStore::delete_blobs deletes non-pending blobs while skipping pending ones,
    //    and track_untethered_blob logs warnings when discard_temp fails for superseded & unadopted temps.
    let w = world().await;
    let failing_store: Arc<dyn BlobStore> = Arc::new(FailingDeleteAndGetStore {
        inner: w.blobstore(),
        fail_get_bytes: false,
        fail_deletes: true,
    });
    let tx = w
        .store
        .transact(DID.to_owned(), failing_store.clone())
        .await
        .unwrap();
    let m1 = tx
        .blob
        .upload_blob_and_get_metadata("image/jpeg".to_owned(), b"dup-bytes".to_vec())
        .await
        .unwrap();
    tx.blob.track_untethered_blob(m1).await.unwrap();
    let m2 = tx
        .blob
        .upload_blob_and_get_metadata("image/jpeg".to_owned(), b"dup-bytes".to_vec())
        .await
        .unwrap();
    let (m2_temp, m2_cid) = (m2.temp_key.clone(), m2.cid);
    tx.blob.track_untethered_blob(m2).await.unwrap();
    // Promote to permanent (clearing tempKey in SQLite too) and upload again to trigger
    // unadopted temp discard warning (blob/mod.rs:733).
    failing_store.make_permanent(m2_temp, m2_cid).await.unwrap();
    let m2_cid_str = m2_cid.to_string();
    tx.blob
        .db
        .run(move |conn| {
            conn.execute(
                "UPDATE blob SET \"tempKey\" = NULL WHERE cid = ?1",
                [&m2_cid_str],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let m3 = tx
        .blob
        .upload_blob_and_get_metadata("image/jpeg".to_owned(), b"dup-bytes".to_vec())
        .await
        .unwrap();
    tx.blob.track_untethered_blob(m3).await.unwrap();
    drop(tx);

    // Upload a pending blob and destroy the actor: non-pending dup-bytes gets deleted,
    // pending blob is skipped and then quarantined from permanent storage.
    let pending_blob = w.upload(b"perm-before-delete").await;
    let pending_cid = pending_blob.get_cid().unwrap();
    let job = w.queue.due(Utc::now(), 1).await.unwrap().pop().unwrap();
    w.blobstore()
        .make_permanent(job.temp_key.clone().unwrap(), pending_cid)
        .await
        .unwrap();
    w.store.destroy(DID, w.blobstore()).await.unwrap();
    assert!(!w.blobstore().has_stored(m2_cid).await.unwrap());
    assert!(w.blobstore().has_stored(pending_cid).await.unwrap());

    // Reject for deleted actor with permanent stored blob quarantines from stored.
    w.scanner.answer(Ok(ScanVerdict::Reject));
    w.worker.pass().await.unwrap();
    assert!(w.blobstore().has_preserved(pending_cid).await.unwrap());

    // cleanup_deleted_actor_blob logs both delete_temp and delete errors on a deleted actor.
    w.worker
        .cleanup_deleted_actor_blob(&job, pending_cid, &failing_store)
        .await;

    // 2. read() returns temp_error when stored is NotFound, and returns stored error when get_bytes fails.
    let w2 = world().await;
    let cid2 = w2.upload(b"only-temp").await.get_cid().unwrap();
    let job2 = w2.queue.due(Utc::now(), 1).await.unwrap().pop().unwrap();
    let temp_err_store: Arc<dyn BlobStore> = Arc::new(FailingDeleteAndGetStore {
        inner: w2.blobstore(),
        fail_get_bytes: false,
        fail_deletes: false,
    });
    assert!(w2.worker.read(&temp_err_store, &job2, cid2).await.is_err());

    let get_err_store: Arc<dyn BlobStore> = Arc::new(FailingDeleteAndGetStore {
        inner: w2.blobstore(),
        fail_get_bytes: true,
        fail_deletes: false,
    });
    assert!(w2.worker.read(&get_err_store, &job2, cid2).await.is_err());

    // 3. scan() returns "gone" when reject() finds deleted actor with no remaining blobs.
    let w3 = world().await;
    let cid3 = w3.upload(b"vanish-mid-scan").await.get_cid().unwrap();
    let job3 = w3.queue.due(Utc::now(), 1).await.unwrap().pop().unwrap();
    let temp3 = job3.temp_key.clone().unwrap();
    let store3 = w3.store.clone();
    let bs3 = w3.blobstore();
    let handle = tokio::runtime::Handle::current();
    *w3.scanner.hook.lock().unwrap() = Some(Box::new(move || {
        let store3 = store3.clone();
        let bs3 = bs3.clone();
        let temp3 = temp3.clone();
        tokio::task::block_in_place(|| {
            handle.block_on(async {
                store3.unlink(DID).await.unwrap();
                let _ = bs3.delete_temp(temp3).await;
                let _ = bs3.delete(cid3).await;
            });
        });
    }));
    w3.scanner.answer(Ok(ScanVerdict::Reject));
    w3.worker.pass().await.unwrap();
    assert_eq!(w3.depth().await, (0, 0));

    // 4. drain_once returns Err(failure) when process fails to settle while depth() still succeeds.
    let w4 = world().await;
    w4.upload(b"delete-blocked").await;
    let db_path = w4.dir.path().join("rsky/blob-scans.sqlite");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute(
        "CREATE TRIGGER block_delete BEFORE DELETE ON blob_scan_job \
         BEGIN SELECT RAISE(ABORT, 'delete blocked'); END;",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(w4.worker.pass().await.is_err());

    // 5. Post-delete sweep logs a warning if delete_all fails after the last scan settles.
    let w5 = world_with(ScriptedScanner::new(), 1).await;
    w5.upload(b"sweep-err").await;
    w5.store.destroy(DID, w5.blobstore()).await.unwrap();
    let blobs_root = w5.dir.path().join("blobs");
    let _ = tokio::fs::remove_dir_all(blobs_root.join(DID)).await;
    tokio::fs::create_dir_all(&blobs_root).await.unwrap();
    tokio::fs::write(blobs_root.join(DID), b"not a dir")
        .await
        .unwrap();
    w5.scanner.answer(Ok(ScanVerdict::Allow));
    w5.worker.pass().await.unwrap();
    assert_eq!(w5.depth().await, (0, 0));
}
