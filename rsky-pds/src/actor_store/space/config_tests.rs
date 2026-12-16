//! A change to a space's configuration is one transaction.

use super::config::*;
use super::*;
use crate::actor_store::db::get_migrated_db;
use rsky_lexicon::com::atproto::{managedspace, memberspace};
use serde_json::json;

const AUTHORITY: &str = "did:plc:auth";
const A: &str = "did:plc:a";
const B: &str = "did:plc:b";
const WINDOW: usize = 100;

async fn store() -> (tempfile::TempDir, SpaceStore) {
    let dir = tempfile::tempdir().unwrap();
    let db = get_migrated_db(dir.path().join("store.sqlite"))
        .await
        .unwrap();
    (dir, SpaceStore::new(AUTHORITY.to_string(), db))
}

fn space() -> SpaceId {
    SpaceId::new(AUTHORITY, "com.example.forum", "self")
}

fn members_policy(publish_members: bool) -> SpacePolicy {
    SpacePolicy::Memberspace(memberspace::Policy {
        publish_members: Some(publish_members),
        ..Default::default()
    })
}

fn managed_policy(publish_policy: bool) -> SpacePolicy {
    SpacePolicy::Managedspace(managedspace::Policy {
        managing_app: "did:web:app.example.com#managing_app".to_string(),
        allowed_apps: None,
        publish_policy: Some(publish_policy),
    })
}

fn member(did: &str, read: bool, write: bool) -> (String, bool, bool) {
    (did.to_string(), read, write)
}

async fn create(store: &SpaceStore, policy: SpacePolicy) -> ConfigChange {
    store.create_space(&space(), policy, WINDOW).await.unwrap()
}

async fn update(store: &SpaceStore, policy: SpacePolicy) -> ConfigChange {
    store.update_space(&space(), policy, WINDOW).await.unwrap()
}

async fn put(store: &SpaceStore, members: Vec<(String, bool, bool)>) -> ConfigChange {
    store.put_members(&space(), members, WINDOW).await.unwrap()
}

async fn remove(store: &SpaceStore, dids: &[&str]) -> ConfigChange {
    let dids = dids.iter().map(|did| did.to_string()).collect();
    store.remove_members(&space(), dids, WINDOW).await.unwrap()
}

async fn joined_writers(store: &SpaceStore, dids: &[&str]) {
    for did in dids {
        store
            .upsert_writer(&space().uri(), did, "3kwriterrev22", None)
            .await
            .unwrap()
            .unwrap();
    }
}

/// `collection/rkey` of every record in the authority's repo.
async fn records(store: &SpaceStore) -> Vec<String> {
    let page = store
        .list_records(&space().uri(), None, 100, None, false)
        .await
        .unwrap();
    page.records
        .iter()
        .map(|row| format!("{}/{}", row.collection, row.rkey))
        .collect()
}

async fn record(store: &SpaceStore, did: &str) -> Option<JsonValue> {
    store
        .get_record(&space().uri(), MEMBER_COLLECTION, did)
        .await
        .unwrap()
        .map(|row| decode_record(&row.value).unwrap())
}

async fn members(store: &SpaceStore) -> Vec<(String, bool, bool)> {
    let rows = store.list_members(&space().uri(), 100, None).await.unwrap();
    rows.into_iter()
        .map(|row| (row.did, row.read, row.write))
        .collect()
}

fn store_error(error: anyhow::Error) -> SpaceStoreError {
    error.downcast::<SpaceStoreError>().unwrap()
}

fn path(did: &str) -> String {
    format!("{MEMBER_COLLECTION}/{did}")
}

#[tokio::test]
async fn an_update_writes_only_the_records_that_change() {
    let (_dir, store) = store().await;
    assert!(create(&store, members_policy(false)).await.commit.is_none());
    put(&store, vec![member(A, true, false), member(B, true, true)]).await;
    assert!(records(&store).await.is_empty());

    let published = update(&store, members_policy(true)).await.commit.unwrap();
    assert_eq!(published.results.len(), 2);
    assert_eq!(records(&store).await, [path(A), path(B)]);

    assert!(update(&store, members_policy(true)).await.commit.is_none());
    let SpacePolicy::Memberspace(policy) = members_policy(true) else {
        unreachable!()
    };
    let with_policy = SpacePolicy::Memberspace(memberspace::Policy {
        publish_policy: Some(true),
        ..policy
    });
    let commit = update(&store, with_policy).await.commit.unwrap();
    assert_eq!(commit.results.len(), 1, "{:?}", commit.results);
    assert_eq!(commit.results[0].collection, POLICY_COLLECTION);

    let commit = update(&store, members_policy(false)).await.commit.unwrap();
    assert_eq!(commit.results.len(), 3);
    assert!(records(&store).await.is_empty());
}

#[tokio::test]
async fn a_policy_of_another_type_drops_the_members() {
    let (_dir, store) = store().await;
    create(&store, members_policy(true)).await;
    put(&store, vec![member(A, true, false), member(B, true, true)]).await;

    let mut change = update(&store, managed_policy(true)).await;
    change.left.sort();
    assert_eq!(change.left, [A, B]);
    assert!(members(&store).await.is_empty());
    assert_eq!(records(&store).await, [format!("{POLICY_COLLECTION}/self")]);

    for refused in [
        store
            .put_members(&space(), vec![member(A, true, true)], WINDOW)
            .await,
        store
            .remove_members(&space(), vec![A.to_string()], WINDOW)
            .await,
    ] {
        assert_eq!(
            store_error(refused.unwrap_err()),
            SpaceStoreError::PolicyMismatch("com.atproto.managedspace.policy".to_string())
        );
    }
    assert!(members(&store).await.is_empty());
    assert!(update(&store, managed_policy(false)).await.left.is_empty());
    let personal = SpacePolicy::Personalspace(Default::default());
    assert!(update(&store, personal).await.commit.is_none());
}

#[tokio::test]
async fn the_last_entry_of_an_account_decides() {
    let (_dir, store) = store().await;
    create(&store, members_policy(true)).await;
    joined_writers(&store, &[A, B, AUTHORITY]).await;

    let change = put(
        &store,
        vec![
            member(A, true, true),
            member(B, false, false),
            member(A, true, false),
            member(AUTHORITY, true, false),
        ],
    )
    .await;
    assert_eq!(
        members(&store).await,
        [member(A, true, false), member(B, false, false)]
    );
    assert_eq!(
        (change.joined, change.left),
        (vec![A.into()], vec![B.into()])
    );
    let removed: Vec<&str> = change
        .removed_writers
        .iter()
        .map(|(did, _)| did.as_str())
        .collect();
    assert_eq!(removed, [A, B]);
    assert!(change.removed_writers[0].1.space_rev < change.removed_writers[1].1.space_rev);
    assert_eq!(record(&store, A).await, Some(member_record(true, false)));

    // As it is already: nothing to commit, and no writer left to remove.
    let again = put(&store, vec![member(A, true, false)]).await;
    assert!(again.commit.is_none());
    assert!(again.removed_writers.is_empty());
}

#[tokio::test]
async fn removing_members_ignores_the_others() {
    let (_dir, store) = store().await;
    create(&store, members_policy(true)).await;
    put(&store, vec![member(A, true, true)]).await;
    joined_writers(&store, &[A, B, AUTHORITY]).await;
    // A list from before the authority was kept off it.
    store
        .put_member(&space().uri(), AUTHORITY, true, true)
        .await
        .unwrap();

    let change = remove(&store, &[A, B, AUTHORITY]).await;
    assert_eq!(change.left, [A, AUTHORITY]);
    assert_eq!(change.removed_writers.len(), 1);
    assert_eq!(change.removed_writers[0].0, A);
    assert_eq!(change.commit.unwrap().results.len(), 1);
    assert!(members(&store).await.is_empty());
    assert!(records(&store).await.is_empty());
}

#[tokio::test]
async fn the_authority_is_never_published_as_a_member() {
    let (_dir, store) = store().await;
    create(&store, members_policy(false)).await;
    put(&store, vec![member(A, true, true)]).await;
    store
        .put_member(&space().uri(), AUTHORITY, true, true)
        .await
        .unwrap();
    update(&store, members_policy(true)).await;
    assert_eq!(records(&store).await, [path(A)]);
}

#[tokio::test]
async fn a_change_whose_records_cannot_be_written_changes_nothing() {
    let (_dir, store) = store().await;
    create(&store, members_policy(true)).await;
    put(&store, vec![member(A, true, true)]).await;
    joined_writers(&store, &[A]).await;
    store
        .db
        .run(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER refuse BEFORE INSERT ON space_oplog \
                 BEGIN SELECT RAISE(ABORT, 'refused'); END",
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let space = space();
    let put = store.put_members(&space, vec![member(A, true, false)], WINDOW);
    assert!(put.await.is_err());
    let remove = store.remove_members(&space, vec![A.to_string()], WINDOW);
    assert!(remove.await.is_err());
    let update = store.update_space(&space, managed_policy(true), WINDOW);
    assert!(update.await.is_err());

    assert_eq!(members(&store).await, [member(A, true, true)]);
    assert_eq!(record(&store, A).await, Some(member_record(true, true)));
    let def = store.live_space_def(&space.uri()).await.unwrap();
    assert_eq!(def.policy, members_policy(true));
    let writers = store.list_writers(&space.uri(), 10, None).await.unwrap();
    assert_eq!(writers.len(), 1);
}

/// 1.15 only flagged a deleted space: its records, log, members and writers
/// stayed.
#[tokio::test]
async fn a_space_created_again_starts_empty() {
    let (_dir, store) = store().await;
    create(&store, members_policy(true)).await;
    put(&store, vec![member(A, true, true)]).await;
    joined_writers(&store, &[A]).await;
    let post = SpaceWrite::Create {
        collection: "com.example.post".to_string(),
        rkey: "old".to_string(),
        value: json!({"text": "before"}),
    };
    let before = store
        .apply_writes(&space(), vec![post], vec![], WINDOW)
        .await
        .unwrap();
    store.flag_repo_deleted(&space().uri()).await.unwrap();
    store
        .db
        .run(|conn| Ok(conn.execute("UPDATE space_def SET deleted = 1", [])?))
        .await
        .unwrap();

    create(&store, members_policy(true)).await;
    assert!(members(&store).await.is_empty());
    assert!(records(&store).await.is_empty());
    let uri = space().uri();
    assert!(store.list_writers(&uri, 10, None).await.unwrap().is_empty());
    let repo = store.live_repo_state(&uri).await.unwrap();
    assert!(repo.rev > before.rev);
    assert_eq!(repo.hash(), LtHash::new().hash());
    assert!(!repo.has_history_since(Some(&before.rev)));

    let same = space();
    let exists = store.create_space(&same, members_policy(true), WINDOW);
    assert_eq!(
        store_error(exists.await.unwrap_err()),
        SpaceStoreError::RecordExists(uri.clone())
    );

    // One that never had a repo gets none.
    let never_used = SpaceId::new(AUTHORITY, "com.example.forum", "other");
    for _ in 0..2 {
        store
            .create_space(&never_used, managed_policy(false), WINDOW)
            .await
            .unwrap();
        store.delete_space(&never_used.uri()).await.unwrap();
    }
    assert!(store.repo_state(&never_used.uri()).await.unwrap().is_none());
}
