//! An object stays for as long as a record names it, public or in a space,
//! and goes when the last one stops.

use super::*;
use crate::actor_store::blob::{BlobMismatch, BlobWorkKind, BlobWorkState};
use crate::actor_store::blobstore::MemoryBlobStore;
use crate::actor_store::space::{encode_record, DEFAULT_OPLOG_WINDOW};
use rsky_lexicon::blob_refs::BlobRef;
use rsky_lexicon::com::atproto::admin::StatusAttr;
use rsky_repo::types::{BlobConstraint, PreparedBlobRef, PreparedDelete};
use serde_json::{json, Value};

const DID: &str = "did:example:alice";
const COLLECTION: &str = "com.example.post";

struct World {
    _dir: tempfile::TempDir,
    store: ActorStore,
    blobstore: Arc<MemoryBlobStore>,
}

async fn world(coexistence: bool) -> World {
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
    )
    .with_coexistence(coexistence);
    let keypair = import_keypair(&[7; 32]).unwrap();
    store.create(DID, &keypair).await.unwrap();
    let world = World {
        _dir: dir,
        store,
        blobstore: Arc::default(),
    };
    let alice = world.transact().await;
    alice.create_repo(vec![], true).await.unwrap();
    world
}

fn space() -> SpaceId {
    SpaceId::new("did:plc:authority", "com.example.forum", "self")
}

fn record(photos: &[&BlobRef]) -> Value {
    let photos: Vec<Value> = photos
        .iter()
        .map(|photo| {
            json!({
                "$type": "blob",
                "ref": {"$link": photo.get_cid().unwrap().to_string()},
                "mimeType": photo.get_mime_type(),
                "size": photo.get_size(),
            })
        })
        .collect();
    json!({"text": "with photos", "photos": photos})
}

fn create(rkey: &str, photos: &[&BlobRef]) -> SpaceWrite {
    SpaceWrite::Create {
        collection: COLLECTION.to_owned(),
        rkey: rkey.to_owned(),
        value: record(photos),
    }
}

fn update(rkey: &str, photos: &[&BlobRef]) -> SpaceWrite {
    SpaceWrite::Update {
        collection: COLLECTION.to_owned(),
        rkey: rkey.to_owned(),
        value: record(photos),
        swap_cid: None,
    }
}

fn delete(rkey: &str) -> SpaceWrite {
    SpaceWrite::Delete {
        collection: COLLECTION.to_owned(),
        rkey: rkey.to_owned(),
        swap_cid: None,
    }
}

fn imported(rkey: &str, photos: &[&BlobRef]) -> ImportedRecord {
    let (cid, bytes) = encode_record(&record(photos)).unwrap();
    ImportedRecord {
        collection: COLLECTION.to_owned(),
        rkey: rkey.to_owned(),
        cid,
        bytes,
        blob_cids: photos
            .iter()
            .map(|photo| photo.get_cid().unwrap().to_string())
            .collect(),
    }
}

fn public_post(rkey: &str, photo: &BlobRef) -> PreparedWrite {
    let record: rsky_repo::types::RepoRecord = serde_json::from_value(json!({
        "$type": "app.bsky.feed.post",
        "text": "hello",
        "createdAt": "2023-01-01T00:00:00.000Z",
    }))
    .unwrap();
    PreparedWrite::Create(PreparedCreateOrUpdate {
        action: WriteOpAction::Create,
        uri: format!("at://{DID}/app.bsky.feed.post/{rkey}"),
        cid: rsky_common::ipld::cid_for_cbor(&record).unwrap(),
        swap_cid: None,
        record,
        blobs: vec![PreparedBlobRef {
            cid: photo.get_cid().unwrap(),
            mime_type: photo.get_mime_type().to_owned(),
            constraints: BlobConstraint {
                max_size: None,
                accept: None,
            },
        }],
    })
}

fn public_deletion(rkey: &str) -> PreparedWrite {
    PreparedWrite::Delete(PreparedDelete {
        action: WriteOpAction::Delete,
        uri: format!("at://{DID}/app.bsky.feed.post/{rkey}"),
        swap_cid: None,
    })
}

async fn upload(alice: &ActorStoreTransactor, bytes: &[u8]) -> BlobRef {
    let metadata = alice
        .blob
        .upload_blob_and_get_metadata("text/plain".to_owned(), bytes.to_vec())
        .await
        .unwrap();
    alice.blob.track_untethered_blob(metadata).await.unwrap()
}

async fn write_to_space(alice: &ActorStoreTransactor, writes: Vec<SpaceWrite>) {
    alice
        .write_to_space(&space(), writes, DEFAULT_OPLOG_WINDOW)
        .await
        .unwrap();
}

impl World {
    async fn transact(&self) -> ActorStoreTransactor {
        self.store
            .transact(DID.to_owned(), self.blobstore.clone())
            .await
            .unwrap()
    }

    async fn blob(&self) -> BlobReader {
        self.store.background_queue.process_all().await;
        let alice = self.store.read(DID.to_owned(), self.blobstore.clone());
        alice.await.unwrap().blob
    }

    /// Whether the account still serves the photo, once the work the writes
    /// before this queued has run.
    async fn serves(&self, photo: &BlobRef) -> bool {
        let cid = photo.get_cid().unwrap();
        self.blob().await.get_blob(cid).await.is_ok()
    }

    async fn is_stored(&self, photo: &BlobRef) -> bool {
        self.store.background_queue.process_all().await;
        let cid = photo.get_cid().unwrap();
        self.blobstore.has_stored(cid).await.unwrap()
    }

    /// What became of each deletion journaled for a photo.
    async fn deletions(&self) -> Vec<BlobWorkState> {
        let work = self.blob().await.blob_work().await.unwrap();
        work.iter()
            .filter(|work| work.kind == BlobWorkKind::Permanent)
            .map(|work| work.state)
            .collect()
    }
}

#[tokio::test]
async fn a_photo_in_a_space_outlives_the_public_post_that_shared_it() {
    for coexistence in [false, true] {
        let world = world(coexistence).await;
        let mut alice = world.transact().await;
        let photo = upload(&alice, b"posted twice").await;
        let post = public_post("3jt5vlkoraa2a", &photo);
        alice.process_writes(vec![post], None).await.unwrap();
        write_to_space(&alice, vec![create("a", &[&photo])]).await;
        let deletion = public_deletion("3jt5vlkoraa2a");
        alice.process_writes(vec![deletion], None).await.unwrap();
        drop(alice);
        assert!(world.serves(&photo).await);
        assert_eq!(world.deletions().await, []);

        let alice = world.transact().await;
        write_to_space(&alice, vec![delete("a")]).await;
        drop(alice);
        assert!(!world.serves(&photo).await);
        if coexistence {
            assert_eq!(world.deletions().await, [BlobWorkState::GcDeferred]);
            assert!(world.is_stored(&photo).await);
            assert_eq!(world.blobstore.destructive_calls(), 0);
        } else {
            assert_eq!(world.deletions().await, [BlobWorkState::Done]);
            assert!(!world.is_stored(&photo).await);
        }
    }
}

#[tokio::test]
async fn a_public_photo_outlives_the_record_in_a_space_that_shared_it() {
    let world = world(false).await;
    let mut alice = world.transact().await;
    let photo = upload(&alice, b"posted twice").await;
    write_to_space(&alice, vec![create("a", &[&photo])]).await;
    let post = public_post("3jt5vlkoraa2a", &photo);
    alice.process_writes(vec![post], None).await.unwrap();
    write_to_space(&alice, vec![delete("a")]).await;
    drop(alice);
    assert!(world.serves(&photo).await);
    assert_eq!(world.deletions().await, []);
}

/// A reversed takedown restores a photo a record in a space still names, and
/// releases one whose record was deleted while it was taken down.
#[tokio::test]
async fn clearing_a_takedown_releases_a_photo_no_record_in_a_space_names() {
    async fn take_down(world: &World, photo: &BlobRef, applied: bool) {
        let alice = world.transact().await;
        let status = StatusAttr {
            applied,
            r#ref: None,
        };
        let cid = photo.get_cid().unwrap();
        alice
            .with_blob_work(alice.blob.update_blob_takedown_status(cid, status))
            .await
            .unwrap();
    }
    let world = world(false).await;
    let alice = world.transact().await;
    let photo = upload(&alice, b"taken down in a space").await;
    write_to_space(&alice, vec![create("a", &[&photo])]).await;
    drop(alice);
    take_down(&world, &photo, true).await;
    assert!(!world.serves(&photo).await);
    take_down(&world, &photo, false).await;
    assert!(world.serves(&photo).await);
    assert_eq!(world.deletions().await, []);

    take_down(&world, &photo, true).await;
    let alice = world.transact().await;
    write_to_space(&alice, vec![delete("a")]).await;
    drop(alice);
    assert_eq!(world.deletions().await, []);
    take_down(&world, &photo, false).await;
    assert!(!world.serves(&photo).await);
    assert_eq!(world.deletions().await, [BlobWorkState::Done]);
    assert!(!world.is_stored(&photo).await);
}

/// Deleting a post and posting its photo again, to another audience say, uses
/// the photo before the deletion it queued has run.
#[tokio::test]
async fn posting_a_photo_again_calls_off_its_deletion() {
    let world = world(false).await;
    let mut alice = world.transact().await;
    let photo = upload(&alice, b"posted again").await;
    let post = public_post("3jt5vlkoraa2a", &photo);
    alice.process_writes(vec![post], None).await.unwrap();
    let deletion = public_deletion("3jt5vlkoraa2a");
    alice.process_writes(vec![deletion], None).await.unwrap();
    let again = upload(&alice, b"posted again").await;
    assert_eq!(again.get_cid().unwrap(), photo.get_cid().unwrap());
    write_to_space(&alice, vec![create("a", &[&again])]).await;
    drop(alice);
    assert!(world.serves(&photo).await);
    assert_eq!(world.deletions().await, [BlobWorkState::Superseded]);
}

#[tokio::test]
async fn an_update_releases_only_the_photos_it_drops() {
    let world = world(false).await;
    let alice = world.transact().await;
    let (kept, dropped) = (upload(&alice, b"kept").await, upload(&alice, b"gone").await);
    write_to_space(&alice, vec![create("a", &[&kept, &dropped])]).await;
    write_to_space(&alice, vec![update("a", &[&kept])]).await;
    drop(alice);
    assert!(world.serves(&kept).await);
    assert!(!world.is_stored(&dropped).await);
}

/// One batch may name a photo twice, and may move it from one record to
/// another.
#[tokio::test]
async fn a_photo_moved_between_records_in_one_batch_stays() {
    let world = world(false).await;
    let alice = world.transact().await;
    let photo = upload(&alice, b"moved").await;
    let twice = vec![create("a", &[&photo, &photo]), create("b", &[&photo])];
    write_to_space(&alice, twice).await;
    let moved = vec![delete("a"), delete("b"), create("c", &[&photo])];
    write_to_space(&alice, moved).await;
    drop(alice);
    assert!(world.serves(&photo).await);
    assert_eq!(world.deletions().await, []);
}

#[tokio::test]
async fn clearing_a_space_releases_the_photos_of_what_it_clears() {
    let world = world(false).await;
    let alice = world.transact().await;
    let (kept, cleared) = (upload(&alice, b"kept").await, upload(&alice, b"gone").await);
    let in_kept_collection = SpaceWrite::Create {
        collection: "com.example.kept".to_owned(),
        rkey: "a".to_owned(),
        value: record(&[&kept]),
    };
    let both = vec![in_kept_collection, create("a", &[&kept, &cleared])];
    write_to_space(&alice, both).await;
    alice
        .with_blob_work(alice.space.clear_repo(&space(), &["com.example.kept"]))
        .await
        .unwrap()
        .unwrap();
    drop(alice);
    assert!(world.serves(&kept).await);
    assert!(!world.is_stored(&cleared).await);
}

#[tokio::test]
async fn deleting_a_space_releases_its_photos() {
    let world = world(false).await;
    let alice = world.transact().await;
    let (elsewhere, only_here) = (upload(&alice, b"kept").await, upload(&alice, b"gone").await);
    write_to_space(&alice, vec![create("a", &[&elsewhere, &only_here])]).await;
    let other = SpaceId::new("did:plc:authority", "com.example.forum", "other");
    alice
        .write_to_space(
            &other,
            vec![create("a", &[&elsewhere])],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    alice
        .with_blob_work(alice.space.delete_space(&space().uri()))
        .await
        .unwrap();
    drop(alice);
    assert!(world.serves(&elsewhere).await);
    assert!(!world.is_stored(&only_here).await);
}

/// An import replaces the whole repo. The photos its records name may have
/// been uploaded already, and the others follow.
#[tokio::test]
async fn an_import_promotes_its_photos_and_releases_the_replaced_ones() {
    for coexistence in [false, true] {
        let world = world(coexistence).await;
        let alice = world.transact().await;
        let (kept, replaced) = (upload(&alice, b"kept").await, upload(&alice, b"gone").await);
        write_to_space(&alice, vec![create("a", &[&kept, &replaced])]).await;
        let uploaded = upload(&alice, b"uploaded first").await;
        let not_uploaded = BlobRef::new(
            Cid::from_str("bafkreibjfgx2gprinfvicegelk5kosd6y2frmqpqzwqkg7usac74l3t2v4").unwrap(),
            "image/png".to_owned(),
            1,
            None,
        );
        let records = vec![
            imported("a", &[&kept]),
            imported("b", &[&uploaded, &not_uploaded]),
        ];
        alice
            .import_space_repo(&space(), records, vec![], DEFAULT_OPLOG_WINDOW)
            .await
            .unwrap();
        drop(alice);
        assert!(world.serves(&kept).await);
        assert!(world.serves(&uploaded).await);
        assert!(!world.serves(&not_uploaded).await);
        assert!(!world.serves(&replaced).await);
        assert_eq!(world.is_stored(&replaced).await, coexistence);
    }
}

/// The photos are checked before the write is made.
#[tokio::test]
async fn a_write_that_names_a_missing_photo_commits_nothing() {
    let world = world(false).await;
    let alice = world.transact().await;
    let photo = upload(&alice, b"uploaded").await;
    let mut mislabelled = record(&[&photo]);
    mislabelled["photos"][0]["mimeType"] = json!("image/png");
    let mut missing = record(&[&photo]);
    missing["photos"][0]["ref"]["$link"] =
        json!("bafkreibjfgx2gprinfvicegelk5kosd6y2frmqpqzwqkg7usac74l3t2v4");
    for (value, is_missing) in [(missing, true), (mislabelled, false)] {
        let write = SpaceWrite::Create {
            collection: COLLECTION.to_owned(),
            rkey: "a".to_owned(),
            value,
        };
        let writes = vec![create("first", &[]), write];
        let refused = alice
            .write_to_space(&space(), writes, DEFAULT_OPLOG_WINDOW)
            .await
            .unwrap_err();
        let mismatch = refused.downcast_ref::<BlobMismatch>().unwrap();
        assert_eq!(matches!(mismatch, BlobMismatch::Missing(_)), is_missing);
        let state = alice.space.repo_state(&space().uri()).await.unwrap();
        assert!(state.is_none());
    }
}

/// One run takes on everything journaled before it starts.
#[tokio::test]
async fn blob_work_is_queued_once_until_it_starts() {
    let world = world(false).await;
    let alice = world.transact().await;
    let photo = upload(&alice, b"gone").await;
    write_to_space(&alice, vec![create("a", &[&photo])]).await;
    write_to_space(&alice, vec![delete("a")]).await;
    let queued = world.store.background_queue.pending();
    assert!(queued > 0);
    world.store.queue_blob_work(DID, world.blobstore.clone());
    assert_eq!(world.store.background_queue.pending(), queued);
    drop(alice);
    assert!(!world.is_stored(&photo).await);
    assert!(world.store.queued_blob_work().is_empty());
}

/// Another process is this account's writer, and its blob work is too.
#[tokio::test]
async fn blob_work_is_left_to_the_accounts_writer() {
    let world = world(false).await;
    let allowlist = world._dir.path().join("write-allowlist.toml");
    std::fs::write(&allowlist, "version = 1\ndefault = \"absent\"\n").unwrap();
    let admission = Arc::new(Admission::from_file(&allowlist).unwrap());
    let restricted = world.store.clone().with_admission(admission);
    restricted.queue_blob_work(DID, world.blobstore.clone());
    assert_eq!(restricted.background_queue.pending(), 0);
}

#[tokio::test]
async fn blob_work_for_an_account_that_is_gone_does_nothing() {
    let world = world(false).await;
    let alice = world.transact().await;
    let photo = upload(&alice, b"left behind").await;
    write_to_space(&alice, vec![create("a", &[&photo])]).await;
    write_to_space(&alice, vec![delete("a")]).await;
    world.store.unlink(DID).await.unwrap();
    drop(alice);
    assert!(world.is_stored(&photo).await);
}

#[tokio::test]
async fn blob_work_of_an_account_that_is_gone_is_nothing_to_do() {
    let world = world(false).await;
    let gone = "did:example:gone";
    world
        .store
        .run_blob_work(gone, world.blobstore.clone())
        .await
        .unwrap();
}
