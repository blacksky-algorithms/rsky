use super::*;
use crate::actor_store::db::get_migrated_db;
use serde_json::json;

const DID: &str = "did:plc:author";
const AUTHORITY: &str = "did:plc:auth";
const SPACE_TYPE: &str = "com.example.forum";
const SKEY: &str = "self";
const POST: &str = "com.example.post";
const BLOB: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
const OTHER_BLOB: &str = "bafkreibjfgx2gprinfvicegelk5kosd6y2frmqpqzwqkg7usac74l3t2v4";

async fn store() -> (tempfile::TempDir, SpaceStore) {
    let dir = tempfile::tempdir().unwrap();
    let db = get_migrated_db(dir.path().join("store.sqlite"))
        .await
        .unwrap();
    (dir, SpaceStore::new(DID.to_string(), db))
}

fn space() -> SpaceId {
    SpaceId::new(AUTHORITY, SPACE_TYPE, SKEY)
}

fn create(rkey: &str, text: &str) -> SpaceWrite {
    SpaceWrite::Create {
        collection: POST.to_string(),
        rkey: rkey.to_string(),
        value: json!({"text": text}),
    }
}

fn update(rkey: &str, text: &str) -> SpaceWrite {
    SpaceWrite::Update {
        collection: "com.example.post".to_string(),
        rkey: rkey.to_string(),
        value: json!({"text": text}),
        swap_cid: None,
    }
}

fn delete(rkey: &str) -> SpaceWrite {
    SpaceWrite::Delete {
        collection: "com.example.post".to_string(),
        rkey: rkey.to_string(),
        swap_cid: None,
    }
}

/// LtHash over the current record rows, recomputed from scratch.
async fn from_scratch_hash(store: &SpaceStore, space_uri: &str) -> [u8; 32] {
    let mut lt = LtHash::new();
    let page = store
        .list_records(space_uri, None, 100, None, false)
        .await
        .unwrap();
    assert!(!page.has_more);
    for row in &page.records {
        lt.add(&element(&row.collection, &row.rkey, &row.cid));
    }
    lt.hash()
}

#[tokio::test]
async fn write_read_roundtrip() {
    let (_dir, store) = store().await;
    let space = space();
    let commit = store
        .apply_writes(
            &space,
            vec![create("3ka", "hello")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    assert_eq!(commit.results.len(), 1);
    let cid = commit.results[0].cid.clone().unwrap();
    assert!(commit.results[0].prev.is_none());

    let record = store
        .get_record(&space.uri(), "com.example.post", "3ka")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.cid, cid);
    assert_eq!(record.rev, commit.rev);
    assert_eq!(
        decode_record(&record.value).unwrap(),
        json!({"text": "hello"})
    );

    // The stored CID matches an independent DAG-CBOR computation.
    let (expect_cid, expect_bytes) = encode_record(&json!({"text": "hello"})).unwrap();
    assert_eq!(record.cid, expect_cid);
    assert_eq!(record.value, expect_bytes);

    let state = store.live_repo_state(&space.uri()).await.unwrap();
    assert_eq!(state.rev, commit.rev);
    assert_eq!(state.authority, AUTHORITY);
    assert_eq!(state.hash(), commit.hash);

    assert!(store
        .get_record(&space.uri(), "com.example.post", "missing")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn lthash_matches_from_scratch_over_arbitrary_sequences() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();

    // create three, update one, delete one, re-create the deleted one
    store
        .apply_writes(
            &space,
            vec![create("a", "one"), create("b", "two"), create("c", "three")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    store
        .apply_writes(
            &space,
            vec![update("b", "two-v2")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    store
        .apply_writes(&space, vec![delete("a")], vec![], DEFAULT_OPLOG_WINDOW)
        .await
        .unwrap();
    let commit = store
        .apply_writes(
            &space,
            vec![create("a", "one-again")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();

    assert_eq!(commit.hash, from_scratch_hash(&store, &uri).await);

    // deleting everything returns the state to all-zeroes
    let commit = store
        .apply_writes(
            &space,
            vec![delete("a"), delete("b"), delete("c")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    assert_eq!(commit.hash, LtHash::new().hash());
    let state = store.live_repo_state(&uri).await.unwrap();
    assert_eq!(state.lthash_state, vec![0u8; 2048]);
}

#[tokio::test]
async fn delete_returns_hash_to_prior_state() {
    let (_dir, store) = store().await;
    let space = space();
    let before = store
        .apply_writes(
            &space,
            vec![create("a", "one")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    store
        .apply_writes(
            &space,
            vec![create("b", "two")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    let after = store
        .apply_writes(&space, vec![delete("b")], vec![], DEFAULT_OPLOG_WINDOW)
        .await
        .unwrap();
    assert_eq!(before.hash, after.hash);
}

#[tokio::test]
async fn strict_action_semantics() {
    let (_dir, store) = store().await;
    let space = space();
    store
        .apply_writes(
            &space,
            vec![create("a", "one")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();

    let err = store
        .apply_writes(
            &space,
            vec![create("a", "dup")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::RecordExists(_))
    ));

    let err = store
        .apply_writes(
            &space,
            vec![update("missing", "x")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::RecordNotFound(_))
    ));

    let err = store
        .apply_writes(
            &space,
            vec![delete("missing")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::RecordNotFound(_))
    ));

    // a failed batch rolls back entirely
    let err = store
        .apply_writes(
            &space,
            vec![create("b", "two"), create("a", "dup")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("RecordExists"));
    assert!(store
        .get_record(&space.uri(), "com.example.post", "b")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn swap_cid_semantics() {
    let (_dir, store) = store().await;
    let space = space();
    let commit = store
        .apply_writes(
            &space,
            vec![create("a", "one")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    let cid = commit.results[0].cid.clone().unwrap();

    // matching swap succeeds
    store
        .apply_writes(
            &space,
            vec![SpaceWrite::Update {
                collection: "com.example.post".to_string(),
                rkey: "a".to_string(),
                value: json!({"text": "two"}),
                swap_cid: Some(cid.clone()),
            }],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();

    // stale swap fails
    let err = store
        .apply_writes(
            &space,
            vec![SpaceWrite::Delete {
                collection: "com.example.post".to_string(),
                rkey: "a".to_string(),
                swap_cid: Some(cid),
            }],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::InvalidSwap(_))
    ));
}

#[tokio::test]
async fn oplog_records_batches_under_one_rev() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();
    let first = store
        .apply_writes(
            &space,
            vec![create("a", "one"), create("b", "two")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    let second = store
        .apply_writes(
            &space,
            vec![update("a", "one-v2"), delete("b")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    assert!(second.rev > first.rev);

    let page = store.list_repo_ops(&uri, None, None, 10, true);
    let page = page.await.unwrap();
    assert!(!page.has_more);
    assert_eq!(
        (page.repo.rev.as_str(), page.repo.hash()),
        (second.rev.as_str(), second.hash)
    );
    let ops = page.ops;
    assert_eq!(ops.len(), 4);
    assert_eq!(ops[0].rev, first.rev);
    assert_eq!(ops[1].rev, first.rev);
    assert_eq!(ops[2].rev, second.rev);
    assert_eq!(ops[3].rev, second.rev);
    // create: no prev; update: prev + new cid; delete: no cid
    assert!(ops[0].prev.is_none() && ops[0].cid.is_some());
    assert!(ops[2].prev.is_some() && ops[2].cid.is_some());
    assert!(ops[3].cid.is_none() && ops[3].prev.is_some());

    // stale values are not inlined: op[0]'s cid was replaced by the update
    assert!(ops[0].value.is_none());
    assert!(ops[2].value.is_some());
    assert!(ops[3].value.is_none());

    // since filters by rev
    let since = Some(first.rev.clone());
    let ops = store
        .list_repo_ops(&uri, since, None, 10, false)
        .await
        .unwrap()
        .ops;
    assert_eq!(ops.len(), 2);
    assert!(ops.iter().all(|op| op.rev == second.rev));
    assert!(ops.iter().all(|op| op.value.is_none()), "none asked for");

    // cursor pages within the result
    let page = store.list_repo_ops(&uri, None, None, 1, true);
    let page = page.await.unwrap();
    assert!(page.has_more);
    assert_eq!(page.ops.len(), 1);
    let cursor = Some(page.ops[0].id);
    let rest = store.list_repo_ops(&uri, None, cursor, 10, true);
    let rest = rest.await.unwrap();
    assert!(!rest.has_more);
    assert_eq!(rest.ops.len(), 3);
}

/// A page of large records ends before it carries more than
/// [`PAGE_VALUE_BYTES`] of them, and the pages after it carry the rest. A
/// record larger than that has a page to itself.
#[tokio::test]
async fn a_page_ends_before_its_values_are_too_large() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();
    let sizes = [600_000, 400_000, 100_000, PAGE_VALUE_BYTES, 1];
    let paths: Vec<String> = (0..sizes.len()).map(|n| format!("3k{n}")).collect();
    let writes = paths.iter().zip(sizes);
    let writes = writes.map(|(rkey, size)| create(rkey, &"x".repeat(size)));
    store
        .apply_writes(&space, writes.collect(), vec![], DEFAULT_OPLOG_WINDOW)
        .await
        .unwrap();

    let (mut records, mut cursor) = (Vec::new(), None);
    loop {
        let page = store.list_records(&uri, None, 10, cursor, true);
        let page = page.await.unwrap();
        let rkeys: Vec<String> = page.records.iter().map(|r| r.rkey.clone()).collect();
        cursor = Some(format!("{POST}/{}", rkeys.last().unwrap()));
        records.push(rkeys);
        if !page.has_more {
            break;
        }
    }
    assert_eq!(
        records,
        [&paths[0..2], &paths[2..3], &paths[3..4], &paths[4..5]]
    );

    let (mut ops, mut cursor) = (Vec::new(), None);
    loop {
        let page = store.list_repo_ops(&uri, None, cursor, 10, true);
        let page = page.await.unwrap();
        assert!(page.ops.iter().all(|op| op.value.is_some()));
        cursor = page.ops.last().map(|op| op.id);
        ops.push(page.ops.into_iter().map(|op| op.rkey).collect::<Vec<_>>());
        if !page.has_more {
            break;
        }
    }
    assert_eq!(ops, records);

    // Without their values all fit on one page.
    let page = store.list_records(&uri, None, 10, None, false);
    let page = page.await.unwrap();
    assert!(!page.has_more);
    assert_eq!(page.records.len(), paths.len());
    assert!(page.records.iter().all(|record| record.value.is_empty()));
    let page = store.list_repo_ops(&uri, None, None, 10, false);
    let page = page.await.unwrap();
    assert!(!page.has_more);
    assert_eq!(page.ops.len(), paths.len());
}

#[tokio::test]
async fn compaction_advances_the_floor_of_the_history() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();
    let mut revs = Vec::new();
    for i in 0..6 {
        let commit = store
            .apply_writes(&space, vec![create(&format!("r{i}"), "x")], vec![], 3)
            .await
            .unwrap();
        revs.push(commit.rev);
    }
    let state = store.live_repo_state(&uri).await.unwrap();
    assert_eq!(state.oplog_floor_rev.as_ref(), Some(&revs[2]));

    // What is kept is served; the repo says whether that is all there was.
    for (since, whole) in [
        (None, false),
        (Some(revs[0].clone()), false),
        (Some(revs[2].clone()), true),
    ] {
        let page = store.list_repo_ops(&uri, since.clone(), None, 10, true);
        let page = page.await.unwrap();
        let kept: Vec<&str> = page.ops.iter().map(|op| op.rev.as_str()).collect();
        assert_eq!(kept, revs[3..]);
        assert_eq!(page.repo.has_history_since(since.as_deref()), whole);
    }
}

#[tokio::test]
async fn list_records_pagination_and_filters() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();
    store
        .apply_writes(
            &space,
            vec![
                create("b", "two"),
                create("a", "one"),
                SpaceWrite::Create {
                    collection: "com.example.like".to_string(),
                    rkey: "z".to_string(),
                    value: json!({"subject": "at://x"}),
                },
            ],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();

    let all = store.list_records(&uri, None, 10, None, true);
    let all = all.await.unwrap();
    assert!(!all.has_more);
    let paths: Vec<String> = all
        .records
        .iter()
        .map(|r| format!("{}/{}", r.collection, r.rkey))
        .collect();
    assert_eq!(
        paths,
        [
            "com.example.like/z",
            "com.example.post/a",
            "com.example.post/b"
        ]
    );

    let filtered = store
        .list_records(&uri, Some(POST.to_string()), 2, None, true)
        .await
        .unwrap();
    assert_eq!(filtered.records.len(), 2);
    assert!(!filtered.has_more, "a full page can be the last one");

    let page = store.list_records(&uri, None, 2, None, true);
    let page = page.await.unwrap();
    assert!(page.has_more);
    assert_eq!(page.records.len(), 2);
    let last = &page.records[1];
    let cursor = format!("{}/{}", last.collection, last.rkey);
    let rest = store
        .list_records(&uri, None, 2, Some(cursor), true)
        .await
        .unwrap();
    assert!(!rest.has_more);
    assert_eq!(rest.records.len(), 1);
    assert_eq!(rest.records[0].rkey, "b");
}

/// The shapes the reference's `enumBlobRefs` and `isLegacyBlobRef` tell apart.
#[test]
fn blob_refs_are_typed_and_name_a_cid() {
    let blob =
        |cid: &str, mime: &str| json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": mime});
    let record = json!({
        "cover": blob(BLOB, "image/png"),
        "gallery": [{"image": blob(OTHER_BLOB, "image/jpeg")}, {"image": blob(BLOB, "image/png")}],
    });
    let refs: Vec<(String, String)> = blob_refs_in_record(&record)
        .into_iter()
        .map(|blob| (blob.cid.to_string(), blob.mime_type))
        .collect();
    assert_eq!(
        refs,
        [
            (OTHER_BLOB.to_string(), "image/jpeg".to_string()),
            (BLOB.to_string(), "image/png".to_string())
        ]
    );
    let untyped_mime = json!({"$type": "blob", "ref": {"$link": BLOB}});
    assert_eq!(
        blob_refs_in_record(&untyped_mime)[0].mime_type,
        "application/octet-stream"
    );
    for not_a_ref in [
        json!({"text": "none"}),
        json!({"$type": "blob", "mimeType": "image/png"}),
        blob("not-a-cid", "image/png"),
        json!({"cid": BLOB, "mimeType": "image/png"}),
    ] {
        assert!(blob_cids_in_record(&not_a_ref).is_empty(), "{not_a_ref}");
    }

    let legacy = json!({"media": [{"cid": BLOB, "mimeType": "video/mp4"}]});
    assert_eq!(legacy_blob_in_record(&legacy), Some(BLOB));
    for not_legacy in [
        record,
        json!({"cid": "not-a-cid", "mimeType": "image/png"}),
        json!({"cid": BLOB, "uri": "at://did:plc:a/app.bsky.feed.post/1"}),
        json!({"cid": BLOB, "mimeType": "image/png", "alt": "a description"}),
    ] {
        assert_eq!(legacy_blob_in_record(&not_legacy), None, "{not_legacy}");
    }
}

#[tokio::test]
async fn blob_refs_follow_record_lifecycle() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();
    let with_blob = |cid: &str| {
        json!({
            "text": "with blob",
            "media": [{
                "$type": "blob",
                "ref": {"$link": cid},
                "mimeType": "image/png",
                "size": 100
            }]
        })
    };

    store
        .apply_writes(
            &space,
            vec![SpaceWrite::Create {
                collection: "com.example.post".to_string(),
                rkey: "a".to_string(),
                value: with_blob(BLOB),
            }],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    assert!(store.space_references_blob(&uri, BLOB).await.unwrap());

    // update swaps the referenced blob
    store
        .apply_writes(
            &space,
            vec![SpaceWrite::Update {
                collection: "com.example.post".to_string(),
                rkey: "a".to_string(),
                value: with_blob(OTHER_BLOB),
                swap_cid: None,
            }],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    assert!(!store.space_references_blob(&uri, BLOB).await.unwrap());
    assert!(store.space_references_blob(&uri, OTHER_BLOB).await.unwrap());

    store
        .apply_writes(&space, vec![delete("a")], vec![], DEFAULT_OPLOG_WINDOW)
        .await
        .unwrap();
    assert!(!store.space_references_blob(&uri, OTHER_BLOB).await.unwrap());
}

#[tokio::test]
async fn repo_lifecycle_flags_and_listing() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();

    // Both of these read the repo table, so a store with no repo row reports
    // RepoNotFound. SpaceNotFound is for a missing *definition*, which
    // `live_space_def` raises; the two were one variant until the lexicon's
    // own distinction was restored.
    assert!(store.repo_state(&uri).await.unwrap().is_none());
    let err = store.live_repo_state(&uri).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::RepoNotFound(_))
    ));
    let err = store.list_repo_ops(&uri, None, None, 10, true);
    let err = err.await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::RepoNotFound(_))
    ));

    store
        .apply_writes(
            &space,
            vec![create("a", "one")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    let other = SpaceId::new(AUTHORITY, SPACE_TYPE, "second");
    store
        .apply_writes(
            &other,
            vec![create("a", "one")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();
    let remote = SpaceId::new("did:plc:remote", SPACE_TYPE, "third");
    store
        .apply_writes(
            &remote,
            vec![create("a", "one")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();

    // list_spaces now returns (uri, authority, created_at) per row.
    let uris = |rows: Vec<(String, String, String)>| -> Vec<String> {
        rows.into_iter().map(|(u, _, _)| u).collect()
    };
    let spaces = store.list_spaces(10, None, None, None).await.unwrap();
    assert_eq!(uris(spaces), vec![other.uri(), uri.clone(), remote.uri()]);
    // the type filter narrows, and a non-matching type yields nothing
    assert!(store
        .list_spaces(10, None, Some("com.other.type".to_string()), None)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        uris(
            store
                .list_spaces(10, None, Some(SPACE_TYPE.to_string()), None)
                .await
                .unwrap()
        ),
        vec![other.uri(), uri.clone(), remote.uri()]
    );
    assert_eq!(
        uris(
            store
                .list_spaces(10, None, None, Some(AUTHORITY.to_string()))
                .await
                .unwrap()
        ),
        vec![other.uri(), uri.clone()]
    );
    assert_eq!(
        uris(
            store
                .list_spaces(10, None, None, Some("did:plc:remote".to_string()))
                .await
                .unwrap()
        ),
        vec![remote.uri()]
    );
    let page = store.list_spaces(1, None, None, None).await.unwrap();
    assert_eq!(uris(page.clone()), vec![other.uri()]);
    let rest = store
        .list_spaces(10, Some(page[0].0.clone()), None, None)
        .await
        .unwrap();
    assert_eq!(uris(rest), vec![uri.clone(), remote.uri()]);

    // A repo row flagged deleted with no `space_def` beside it is the 1.15
    // shape, and migration 010 clears exactly it -- a member's repo marked
    // deleted for another account's space "stay[s] theirs to read". Nothing
    // this version writes can produce the shape, since `delete_space` flags
    // `space_def` in the same transaction.
    //
    // The read gates key on `space_def` alone, so the flag does not refuse a
    // read. The write path is not so forgiving: `apply_writes_tx` keeps its
    // own check on the repo row, separate from `require_not_deleted`, and
    // still refuses with `SpaceDeleted`. Both halves are asserted below,
    // because they disagree and each is easy to change by accident.
    assert!(store.flag_repo_deleted(&uri).await.unwrap());
    assert!(!store
        .flag_repo_deleted("at://missing/space/x/y")
        .await
        .unwrap());
    assert!(store.live_repo_state(&uri).await.unwrap().deleted);
    // record rows survive the flag
    assert!(store
        .get_record(&uri, "com.example.post", "a")
        .await
        .unwrap()
        .is_some());
    // but a write into that repo is refused, by the repo row alone
    let err = store
        .apply_writes(
            &space,
            vec![create("b", "no")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<SpaceStoreError>(),
            Some(SpaceStoreError::SpaceDeleted(_))
        ),
        "{err:?}"
    );
    assert_eq!(
        uris(store.list_spaces(10, None, None, None).await.unwrap()),
        vec![other.uri(), remote.uri()]
    );
}

#[tokio::test]
async fn space_def_crud_and_members() {
    let (_dir, store) = store().await;
    let uri = space().uri();
    let def = SpaceDefRow {
        space_uri: uri.clone(),
        space_type: SPACE_TYPE.to_string(),
        skey: SKEY.to_string(),
        policy: SpacePolicy::Memberspace(Default::default()),
        deleted: false,
    };
    assert!(store.get_space_def(&uri).await.unwrap().is_none());
    let err = store.live_space_def(&uri).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::SpaceNotFound(_))
    ));

    let created = space();
    let create_space = || store.create_space(&created, def.policy.clone(), DEFAULT_OPLOG_WINDOW);
    create_space().await.unwrap();
    assert_eq!(store.live_space_def(&uri).await.unwrap(), def);

    // duplicate creation is rejected
    let err = create_space().await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::RecordExists(_))
    ));

    let updated = SpaceDefRow {
        policy: SpacePolicy::Managedspace(rsky_lexicon::com::atproto::managedspace::Policy {
            managing_app: "did:web:app.example.com#managing_app".to_string(),
            allowed_apps: None,
            publish_policy: None,
        }),
        ..def.clone()
    };
    let update = |space| store.update_space(space, updated.policy.clone(), DEFAULT_OPLOG_WINDOW);
    let updated_space = space();
    update(&updated_space).await.unwrap();
    assert_eq!(store.live_space_def(&uri).await.unwrap(), updated);

    let missing = SpaceId::new(AUTHORITY, SPACE_TYPE, "missing");
    let err = update(&missing).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::SpaceNotFound(_))
    ));

    // members
    store
        .put_member(&uri, "did:plc:m2", true, false)
        .await
        .unwrap();
    store
        .put_member(&uri, "did:plc:m1", true, true)
        .await
        .unwrap();
    let dids =
        |rows: Vec<MemberRow>| -> Vec<String> { rows.into_iter().map(|row| row.did).collect() };
    let all = store.list_members(&uri, 10, None).await.unwrap();
    assert!(all
        .iter()
        .all(|row| !row.member_rev.is_empty() && !row.added_at.is_empty()));
    assert_eq!(dids(all.clone()), vec!["did:plc:m1", "did:plc:m2"]);
    assert!(all[0].read && all[0].write);
    assert!(all[1].read && !all[1].write);
    let page = store.list_members(&uri, 1, None).await.unwrap();
    assert_eq!(dids(page.clone()), vec!["did:plc:m1"]);
    assert_eq!(
        dids(
            store
                .list_members(&uri, 10, Some(page[0].did.clone()))
                .await
                .unwrap()
        ),
        vec!["did:plc:m2"]
    );
    // putMember replaces both booleans together and restamps the row.
    let before = store.list_members(&uri, 10, None).await.unwrap();
    let m1_rev = before[0].member_rev.clone();
    store
        .put_member(&uri, "did:plc:m1", true, false)
        .await
        .unwrap();
    let after = store.list_members(&uri, 10, None).await.unwrap();
    assert!(!after[0].write, "putMember must replace the write boolean");
    assert_ne!(after[0].member_rev, m1_rev, "putMember restamps memberRev");
    assert_eq!(
        store.member_access(&uri, "did:plc:m2").await.unwrap(),
        Some((true, false))
    );
    assert_eq!(store.member_access(&uri, "did:plc:m9").await.unwrap(), None);
    // deletion flags and blocks updates, and answers the
    // members there were, keeping no list of them or of the writers
    store
        .put_member(&uri, "did:plc:m3", true, true)
        .await
        .unwrap();
    store
        .upsert_writer(&uri, "did:plc:w1", "3kwriterrev", None)
        .await
        .unwrap();
    let deleted = store.delete_space(&uri).await.unwrap();
    assert_eq!(deleted, ["did:plc:m1", "did:plc:m2", "did:plc:m3"]);
    assert!(store.list_writers(&uri, 10, None).await.unwrap().is_empty());
    assert!(store.delete_space(&uri).await.unwrap().is_empty());
    for late in [
        store
            .put_members(&space(), vec![], DEFAULT_OPLOG_WINDOW)
            .await
            .map(|_| ()),
        store
            .remove_members(&space(), vec![], DEFAULT_OPLOG_WINDOW)
            .await
            .map(|_| ()),
        update(&updated_space).await.map(|_| ()),
        store
            .apply_writes(
                &space(),
                vec![super::tests::create("late", "late")],
                vec![],
                DEFAULT_OPLOG_WINDOW,
            )
            .await
            .map(|_| ()),
        store.clear_repo(&space(), &[]).await.map(|_| ()),
        store
            .upsert_writer(&uri, "did:plc:w1", "3kwriterrew", None)
            .await
            .map(|_| ()),
    ] {
        assert!(matches!(
            late.unwrap_err().downcast_ref::<SpaceStoreError>(),
            Some(SpaceStoreError::SpaceDeleted(_))
        ));
    }
    let err = store.live_space_def(&uri).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::SpaceDeleted(_))
    ));
    // ... and imports: importSpaceMeta does not bring a deleted space back.
    let err = store
        .import_meta(
            updated,
            vec![("did:plc:m3".to_string(), true, true)],
            vec![],
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<SpaceStoreError>(),
        Some(SpaceStoreError::SpaceNotFound(_))
    ));
    assert!(store.list_members(&uri, 10, None).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_store_from_before_the_sequenced_writer_set_is_migrated_on_use() {
    use crate::actor_store::db::{get_db, ACTOR_DB_MIGRATIONS};
    use crate::db::migrator::{migrate_to_latest, MigrationSet};
    let dir = tempfile::tempdir().unwrap();
    let db = get_db(dir.path().join("store.sqlite")).unwrap();
    // The schema an account had before the upgrade: every migration up to 007.
    migrate_to_latest(
        &db,
        MigrationSet {
            shared: &ACTOR_DB_MIGRATIONS[..1],
            local: &ACTOR_DB_MIGRATIONS[1..7],
            legacy: None,
        },
    )
    .await
    .unwrap();
    let uri = space().uri();
    let insert_uri = uri.clone();
    db.run(move |conn| {
        conn.execute(
            // A real TID: migration 008 carries a rev forward only when it is
            // one, since the next writer update parses it back.
            "INSERT INTO space_writer (space_uri, did, rev, hash) VALUES (?1, 'did:plc:w0', '3kqcb45gzpk2c', 'aa')",
            params![insert_uri],
        )?;
        Ok(())
    })
    .await
    .unwrap();

    // Reading the writer set through such a store migrates it first, and the
    // existing writer takes its rev as its space revision.
    let store = SpaceStore::new(DID.to_string(), db);
    let writers = store.list_writers(&uri, 10, None).await.unwrap();
    assert_eq!(writers.len(), 1);
    assert_eq!(writers[0].space_rev, "3kqcb45gzpk2c");
    store
        .upsert_writer(&uri, "did:plc:w1", "3knew", None)
        .await
        .unwrap();
    let writers = store.list_writers(&uri, 10, None).await.unwrap();
    assert_eq!(writers[1].did, "did:plc:w1");
    assert!(writers[1].space_rev > writers[0].space_rev);
}

/// A store at the schema before policies became JSON (every migration up to
/// 005), as an account created under an older rsky-pds has.
async fn store_before_json_policies() -> (tempfile::TempDir, ActorDb) {
    use crate::actor_store::db::{get_db, ACTOR_DB_MIGRATIONS};
    use crate::db::migrator::{migrate_to_latest, MigrationSet};
    let dir = tempfile::tempdir().unwrap();
    let db = get_db(dir.path().join("store.sqlite")).unwrap();
    migrate_to_latest(
        &db,
        MigrationSet {
            shared: &ACTOR_DB_MIGRATIONS[..1],
            local: &ACTOR_DB_MIGRATIONS[1..5],
            legacy: None,
        },
    )
    .await
    .unwrap();
    (dir, db)
}

fn managed_def(uri: &str) -> SpaceDefRow {
    SpaceDefRow {
        space_uri: uri.to_string(),
        space_type: SPACE_TYPE.to_string(),
        skey: SKEY.to_string(),
        policy: SpacePolicy::Managedspace(rsky_lexicon::com::atproto::managedspace::Policy {
            managing_app: "did:web:app.example.com#managing_app".to_string(),
            allowed_apps: None,
            publish_policy: None,
        }),
        deleted: false,
    }
}

#[tokio::test]
async fn a_policy_already_in_json_survives_migration_006() {
    use crate::actor_store::db::ACTOR_DB_MIGRATION_SET;
    use crate::db::migrator::migrate_to_latest;
    let (_dir, db) = store_before_json_policies().await;
    // One row as the old code wrote it, one already holding a JSON policy (as
    // a write through a store opened for reading leaves it).
    let json_uri = space().uri();
    let old_uri = SpaceId::new(AUTHORITY, SPACE_TYPE, "old").uri();
    let json_policy = serde_json::to_string(&managed_def(&json_uri).policy).unwrap();
    let (j, o) = (json_uri.clone(), old_uri.clone());
    db.run(move |conn| {
        conn.execute(
            "INSERT INTO space_def (space_uri, space_type, skey, policy, deleted, created_at) \
             VALUES (?1, ?2, ?3, ?4, 0, '2026-11-24T19:00:52Z')",
            params![j, SPACE_TYPE, SKEY, json_policy],
        )?;
        conn.execute(
            "INSERT INTO space_def \
             (space_uri, space_type, skey, policy, managing_app, deleted, created_at) \
             VALUES (?1, ?2, 'old', 'managing-app', 'did:web:app.example.com#managing_app', 0, \
             '2026-11-24T19:00:52Z')",
            params![o, SPACE_TYPE],
        )?;
        Ok(())
    })
    .await
    .unwrap();

    migrate_to_latest(&db, ACTOR_DB_MIGRATION_SET)
        .await
        .unwrap();

    let store = SpaceStore::new(DID.to_string(), db);
    // The JSON policy is kept, not replaced by a plain memberspace ...
    assert_eq!(
        store.live_space_def(&json_uri).await.unwrap(),
        managed_def(&json_uri)
    );
    // ... and the old enum is still converted.
    assert_eq!(
        store.live_space_def(&old_uri).await.unwrap().policy,
        managed_def(&old_uri).policy
    );
}

#[tokio::test]
async fn writing_a_policy_migrates_an_older_store_first() {
    let (_dir, db) = store_before_json_policies().await;
    let store = SpaceStore::new(DID.to_string(), db.clone());
    let uri = space().uri();

    store
        .create_space(&space(), managed_def(&uri).policy, DEFAULT_OPLOG_WINDOW)
        .await
        .unwrap();

    // The JSON policy went into a store already at the JSON schema, so no
    // later migration can rewrite it.
    let applied = db
        .run(|conn| {
            let mut stmt = conn.prepare("SELECT name FROM migrations")?;
            let names = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<String>, rusqlite::Error>>()?;
            Ok(names)
        })
        .await
        .unwrap();
    assert!(applied.contains(&"006".to_string()), "applied: {applied:?}");
    assert_eq!(store.live_space_def(&uri).await.unwrap(), managed_def(&uri));
}

#[tokio::test]
async fn writers_and_jti() {
    let (_dir, store) = store().await;
    let uri = space().uri();

    store
        .upsert_writer(&uri, "did:plc:w1", "3ka", Some("aa".to_string()))
        .await
        .unwrap();
    store
        .upsert_writer(&uri, "did:plc:w1", "3kb", None)
        .await
        .unwrap();
    store
        .upsert_writer(&uri, "did:plc:w0", "3kc", None)
        .await
        .unwrap();
    // The writer set is a feed in space-revision order: w1's update to 3kb
    // came before w0's first, so w1 is first.
    let writers = store.list_writers(&uri, 10, None).await.unwrap();
    assert_eq!(writers.len(), 2);
    assert_eq!(writers[0].did, "did:plc:w1");
    assert_eq!(writers[0].rev, "3kb");
    assert!(writers[0].hash.is_none());
    assert_eq!(writers[1].did, "did:plc:w0");
    assert!(writers[0].space_rev < writers[1].space_rev);
    let page = store.list_writers(&uri, 1, None).await.unwrap();
    let rest = store
        .list_writers(&uri, 10, Some(page[0].space_rev.clone()))
        .await
        .unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].did, "did:plc:w0");

    // Writers that share a revision, as those from before the set was
    // sequenced may, come on one page: the next starts after the revision.
    store
        .db
        .run(|conn| {
            for did in ["did:plc:t0", "did:plc:t1", "did:plc:t2"] {
                conn.execute(
                    "INSERT INTO space_writer (space_uri, did, rev, hash, space_rev) \
                     VALUES (?1, ?2, '', NULL, '')",
                    params![space().uri(), did],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let dids = |writers: &[SpaceWriterRow]| -> Vec<String> {
        writers.iter().map(|writer| writer.did.clone()).collect()
    };
    let tied = store.list_writers(&uri, 2, None).await.unwrap();
    assert_eq!(dids(&tied), ["did:plc:t0", "did:plc:t1", "did:plc:t2"]);
    let next = store.list_writers(&uri, 1, Some(String::new())).await;
    assert_eq!(dids(&next.unwrap()), ["did:plc:w1"]);
    let feed = store.list_writer_feed(&uri, 2, None).await.unwrap();
    assert_eq!(feed.len(), 3);
    store
        .db
        .run(|conn| Ok(conn.execute("DELETE FROM space_writer WHERE space_rev = ''", [])?))
        .await
        .unwrap();

    // A repeated update changes nothing, its space revision included; a new
    // one moves the writer to the end of the feed.
    store
        .upsert_writer(&uri, "did:plc:w1", "3kb", None)
        .await
        .unwrap();
    assert_eq!(store.list_writers(&uri, 10, None).await.unwrap(), writers);
    store
        .upsert_writer(&uri, "did:plc:w1", "3kd", Some("bb".to_string()))
        .await
        .unwrap();
    let moved = store.list_writers(&uri, 10, None).await.unwrap();
    assert_eq!(moved[1].did, "did:plc:w1");
    assert!(moved[1].space_rev > writers[1].space_rev);
    let caught_up = store
        .list_writers(&uri, 10, Some(moved[1].space_rev.clone()))
        .await
        .unwrap();
    assert!(caught_up.is_empty());

    // An update that does not advance the writer is ignored and reports no
    // advance: a lower revision, or the same one again.
    assert_eq!(
        store
            .upsert_writer(&uri, "did:plc:w1", "3kc", Some("cc".to_string()))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .upsert_writer(&uri, "did:plc:w1", "3kd", Some("dd".to_string()))
            .await
            .unwrap(),
        None
    );
    assert_eq!(store.list_writers(&uri, 10, None).await.unwrap(), moved);
    // The same revision may fill in a digest the row lacked.
    let w0_rev = moved[0].rev.clone();
    assert!(moved[0].hash.is_none());
    let filled = store
        .upsert_writer(&uri, "did:plc:w0", &w0_rev, Some("ee".to_string()))
        .await
        .unwrap()
        .expect("filling a missing digest is an update");
    // An accepted update reports the space revision it was assigned and the
    // space's latest before it.
    assert_eq!(
        filled.prev_space_rev.as_deref(),
        Some(moved[1].space_rev.as_str())
    );
    let after = store.list_writers(&uri, 10, None).await.unwrap();
    assert_eq!(after[1].did, "did:plc:w0");
    assert_eq!(after[1].hash.as_deref(), Some("ee"));
    assert_eq!(after[1].space_rev, filled.space_rev);

    // jti: single-use, expired entries purged
    assert!(store.consume_jti("n1", 2000, 1000).await.unwrap());
    assert!(!store.consume_jti("n1", 2000, 1000).await.unwrap());
    assert!(store.consume_jti("n2", 9000, 3000).await.unwrap());
    // n1 expired at 2000 and was purged by the now=3000 call
    assert!(store.consume_jti("n1", 9000, 3000).await.unwrap());
}

const FOREVER: &str = "2999-01-01T00:00:00.000Z";
const LONG_AGO: &str = "2000-01-01T00:00:00.000Z";

fn subscriber(n: i64) -> Subscriber {
    Subscriber {
        endpoint: format!("https://{n:03}.example"),
        service: format!("did:web:{n:03}.example"),
    }
}

/// The alpha's registrations last until they expire, are renewed by their
/// endpoint, and go with the space.
#[tokio::test]
async fn subscribers_are_kept_until_they_expire_or_the_space_is_deleted() {
    let (_dir, store) = store().await;
    let (uri, other) = (space().uri(), "at://did:plc:auth/space/a.b.c/other");
    let put =
        |uri: &'static str, n, expires_at| store.put_subscriber(uri, subscriber(n), expires_at);
    let uri: &'static str = uri.leak();
    assert!(put(uri, 1, LONG_AGO).await.unwrap());
    assert!(store.subscribers(uri).await.unwrap().is_empty());
    assert!(put(uri, 2, FOREVER).await.unwrap());
    assert!(put(uri, 1, FOREVER).await.unwrap());
    assert!(put(other, 2, FOREVER).await.unwrap());
    assert_eq!(
        store.subscribers(uri).await.unwrap(),
        [subscriber(1), subscriber(2)]
    );

    store.clear_subscribers(uri).await.unwrap();
    assert!(store.subscribers(uri).await.unwrap().is_empty());
    assert_eq!(store.subscribers(other).await.unwrap(), [subscriber(2)]);
}

/// A service cannot take over the endpoint another is registered at. A row
/// from 1.15 may name no service: it is told nothing, and is taken over by
/// the first service that registers at its endpoint.
#[tokio::test]
async fn a_subscriber_keeps_its_endpoint() {
    let (_dir, store) = store().await;
    let uri = space().uri();
    let unnamed = uri.clone();
    store
        .db
        .run(move |conn| {
            conn.execute(
                "INSERT INTO space_host_reg (space_uri, endpoint, expires_at) VALUES (?1, ?2, ?3)",
                [&unnamed, &subscriber(1).endpoint, FOREVER],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(store.subscribers(&uri).await.unwrap().is_empty());
    assert!(store
        .put_subscriber(&uri, subscriber(1), FOREVER)
        .await
        .unwrap());

    let intruder = Subscriber {
        service: "did:web:other.example".to_string(),
        ..subscriber(1)
    };
    assert!(!store.put_subscriber(&uri, intruder, FOREVER).await.unwrap());
    assert_eq!(store.subscribers(&uri).await.unwrap(), [subscriber(1)]);
}

/// A space takes so many of the alpha's registrations. A renewal always fits,
/// and one that expired makes room for another.
#[tokio::test]
async fn a_space_takes_so_many_subscribers() {
    let (_dir, store) = store().await;
    let uri = space().uri();
    for n in 1..=MAX_SUBSCRIBERS {
        assert!(store
            .put_subscriber(&uri, subscriber(n), FOREVER)
            .await
            .unwrap());
    }
    let one_more = subscriber(MAX_SUBSCRIBERS + 1);
    let put = |subscriber, expires_at| store.put_subscriber(&uri, subscriber, expires_at);
    assert!(!put(one_more.clone(), FOREVER).await.unwrap());
    assert!(put(subscriber(1), LONG_AGO).await.unwrap());
    assert!(put(one_more.clone(), FOREVER).await.unwrap());
    let subscribers = store.subscribers(&uri).await.unwrap();
    assert_eq!(subscribers.len() as i64, MAX_SUBSCRIBERS);
    assert!(!subscribers.contains(&subscriber(1)));
    assert!(subscribers.contains(&one_more));
}

fn registration(token: &str, expires_at: &str, account: Option<&str>) -> NewSyncRegistration {
    NewSyncRegistration {
        endpoint: "https://syncer.example".to_string(),
        token: token.to_string(),
        expires_at: expires_at.to_string(),
        jti: format!("jti-{token}"),
        account: account.map(str::to_string),
    }
}

/// Registers as many syncers as are asked for, until `expires_at`. Answers
/// how many the space took.
async fn register_many(
    store: &SpaceStore,
    prefix: &str,
    count: i64,
    expires_at: &str,
    account: Option<&str>,
) -> i64 {
    let mut taken = 0;
    for n in 0..count {
        let new = registration(&format!("{prefix}{n:03}"), expires_at, account);
        let registered = store.put_sync_registration(&space().uri(), new).await;
        taken += i64::from(registered.unwrap());
    }
    taken
}

/// So many of the syncers registered for a space may be on one account's
/// delegation, so many on none, and so many in all. A renewal always fits.
#[tokio::test]
async fn a_space_takes_so_many_syncers_of_each_account_and_in_all() {
    let (_dir, store) = store().await;
    let uri = space().uri();
    let most = MAX_ACCOUNT_REGISTRATIONS;
    let count = most + 1;
    assert_eq!(
        register_many(&store, "a", count, FOREVER, Some("did:plc:a")).await,
        most
    );
    let renewal = registration("a000", FOREVER, Some("did:plc:a"));
    assert!(store.put_sync_registration(&uri, renewal).await.unwrap());
    assert_eq!(
        register_many(&store, "b", count, FOREVER, Some("did:plc:b")).await,
        most
    );
    let anonymous = MAX_ANONYMOUS_REGISTRATIONS;
    assert_eq!(
        register_many(&store, "n", anonymous + 1, FOREVER, None).await,
        anonymous
    );
    let mut left = MAX_SYNC_REGISTRATIONS - anonymous - 2 * most;
    for n in 0.. {
        let account = format!("did:plc:{n}");
        let taken = register_many(&store, &account, most, FOREVER, Some(&account)).await;
        assert_eq!(taken, left.min(most));
        left -= taken;
        if taken < most {
            break;
        }
    }
    let registrations = store.sync_registrations(&uri).await.unwrap();
    assert_eq!(registrations.len() as i64, MAX_SYNC_REGISTRATIONS);
}

/// A registration that lapsed is kept, to be told of its lapse or of the
/// deletion, until another takes its place: the one that lapsed first goes
/// first.
#[tokio::test]
async fn a_new_syncer_takes_the_place_of_the_one_that_lapsed_first() {
    let (_dir, store) = store().await;
    let uri = space().uri();
    let account = Some("did:plc:a");
    for n in 0..MAX_ACCOUNT_REGISTRATIONS {
        let expires_at = format!("2000-01-{:02}T00:00:00.000Z", n + 1);
        let new = registration(&format!("{n:02}"), &expires_at, account);
        assert!(store.put_sync_registration(&uri, new).await.unwrap());
    }
    let tokens = || async {
        let registrations = store.sync_registrations(&uri).await.unwrap();
        let mut tokens: Vec<_> = registrations.into_iter().map(|r| r.token).collect();
        tokens.sort();
        tokens
    };
    let all = tokens().await;
    assert_eq!(all.len() as i64, MAX_ACCOUNT_REGISTRATIONS);

    let other = registration("other", FOREVER, Some("did:plc:b"));
    assert!(store.put_sync_registration(&uri, other).await.unwrap());
    assert_eq!(tokens().await, [all.clone(), vec!["other".into()]].concat());
    let new = registration("new", FOREVER, account);
    assert!(store.put_sync_registration(&uri, new).await.unwrap());
    let left = [all[1..].to_vec(), vec!["new".into(), "other".into()]];
    assert_eq!(tokens().await, left.concat());

    // In all, the same.
    register_many(&store, "n", MAX_SYNC_REGISTRATIONS, LONG_AGO, None).await;
    let registrations = store.sync_registrations(&uri).await.unwrap();
    let anonymous = registrations
        .iter()
        .filter(|registration| registration.token.starts_with('n') && registration.token != "new");
    assert_eq!(anonymous.count() as i64, MAX_ANONYMOUS_REGISTRATIONS);
}

/// A lapse is claimed once, by whoever marks it first, and a renewal that
/// lapses in its turn is claimed again.
#[tokio::test]
async fn a_lapse_is_claimed_once() {
    let (_dir, store) = store().await;
    let uri = space().uri();
    let claim =
        |lapsed_at| store.mark_expiry_notified(&uri, "https://syncer.example", "token", lapsed_at);
    let put =
        |expires_at| store.put_sync_registration(&uri, registration("token", expires_at, None));
    assert!(put(LONG_AGO).await.unwrap());
    assert!(claim(LONG_AGO).await.unwrap());
    assert!(!claim(LONG_AGO).await.unwrap());
    let later = "2001-01-01T00:00:00.000Z";
    assert!(put(later).await.unwrap());
    assert!(!claim(LONG_AGO).await.unwrap());
    assert!(claim(later).await.unwrap());
}

/// No syncer can register for a space that was deleted: it would never be
/// told.
#[tokio::test]
async fn a_deleted_space_takes_no_registrations() {
    let (_dir, store) = store().await;
    let uri = space().uri();
    store
        .create_space(&space(), managed_def(&uri).policy, DEFAULT_OPLOG_WINDOW)
        .await
        .unwrap();
    store.delete_space(&uri).await.unwrap();
    let refused = [
        store.put_subscriber(&uri, subscriber(1), FOREVER).await,
        store
            .put_sync_registration(&uri, registration("token", FOREVER, None))
            .await,
    ];
    for refused in refused {
        assert!(matches!(
            refused.unwrap_err().downcast_ref::<SpaceStoreError>(),
            Some(SpaceStoreError::SpaceDeleted(_))
        ));
    }
}

#[tokio::test]
async fn oplog_window_env_override() {
    // not set: default
    std::env::remove_var("PDS_SPACE_OPLOG_WINDOW");
    assert_eq!(oplog_window(), DEFAULT_OPLOG_WINDOW);
    std::env::set_var("PDS_SPACE_OPLOG_WINDOW", "5");
    assert_eq!(oplog_window(), 5);
    std::env::set_var("PDS_SPACE_OPLOG_WINDOW", "0");
    assert_eq!(oplog_window(), 1);
    std::env::remove_var("PDS_SPACE_OPLOG_WINDOW");
}

/// clearRecords changes nothing where there is no record to delete
/// (reference `records.test.ts`, "is a no-op on an empty or unwritten repo").
#[tokio::test]
async fn clearing_a_repo_with_no_records_changes_nothing() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();
    assert_eq!(store.clear_repo(&space, &[]).await.unwrap(), None);
    assert_eq!(store.repo_state(&uri).await.unwrap(), None);

    let window = DEFAULT_OPLOG_WINDOW;
    let created = vec![create("a", "one")];
    store
        .apply_writes(&space, created, vec![], window)
        .await
        .unwrap();
    let written = store.repo_state(&uri).await.unwrap();
    assert_eq!(store.clear_repo(&space, &[POST]).await.unwrap(), None);
    assert_eq!(store.repo_state(&uri).await.unwrap(), written);
    let commit = store.clear_repo(&space, &[]).await.unwrap().unwrap();
    let cleared = store.repo_state(&uri).await.unwrap();
    assert_eq!(cleared.as_ref().unwrap().rev, commit.rev);
    assert_eq!(commit.hash, LtHash::new().hash());
    assert_eq!(store.clear_repo(&space, &[]).await.unwrap(), None);
    assert_eq!(store.repo_state(&uri).await.unwrap(), cleared);
}

/// A repo's revisions only go up, even when its last one is ahead of this
/// host's clock: syncers ignore a revision that does not. Its operation log
/// starts over, and does not pass for the history before it.
#[tokio::test]
async fn clearing_and_importing_advance_past_the_current_revision() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();
    let window = DEFAULT_OPLOG_WINDOW;
    let ahead = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as usize
        + 3_600_000_000;
    let ahead = TID::from_time(ahead, 0).to_string();
    let write = |rkey| store.apply_writes(&space, vec![create(rkey, "one")], vec![], window);
    write("first").await.unwrap();
    let (ahead_uri, ahead_rev) = (uri.clone(), ahead.clone());
    store
        .db
        .run(move |conn| {
            conn.execute(
                "UPDATE space_repo SET rev = ?2 WHERE space_uri = ?1",
                [&ahead_uri, &ahead_rev],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let imported = || ImportedRecord {
        collection: POST.to_string(),
        rkey: "b".to_string(),
        cid: "bafyreiimportedrecord".to_string(),
        bytes: vec![0xa0],
        blob_cids: vec![],
    };
    for imports in [false, true] {
        let written = write("a").await.unwrap().rev;
        assert!(written > ahead, "{written} after {ahead}");
        let commit = if imports {
            let records = vec![imported()];
            store
                .replace_repo(&space, records, vec![], vec![], window)
                .await
                .unwrap()
        } else {
            store.clear_repo(&space, &[]).await.unwrap().unwrap()
        };
        assert!(commit.rev > written, "{} after {written}", commit.rev);
        let page = store.list_repo_ops(&uri, None, None, 10, true);
        let page = page.await.unwrap();
        assert!(page.ops.is_empty(), "{:?}", page.ops);
        assert_eq!(page.repo.rev, commit.rev);
        assert!(page.repo.has_history_since(Some(&commit.rev)));
        assert!(!page.repo.has_history_since(Some(&written)));
        assert!(!page.repo.has_history_since(None));
    }
}

/// An imported repo's records keep their blob references, so the blobs stay
/// listed and served.
#[tokio::test]
async fn an_imported_repo_keeps_its_records_blob_references() {
    let (_dir, store) = store().await;
    let space = space();
    let records = vec![ImportedRecord {
        collection: "com.example.post".to_string(),
        rkey: "a".to_string(),
        cid: "bafyreiimportedrecord".to_string(),
        bytes: vec![0xa0],
        blob_cids: vec![BLOB.to_string()],
    }];
    store
        .replace_repo(&space, records, vec![], vec![], 100)
        .await
        .unwrap();
    assert!(store
        .space_references_blob(&space.uri(), BLOB)
        .await
        .unwrap());
    assert!(!store
        .space_references_blob(&space.uri(), OTHER_BLOB)
        .await
        .unwrap());
}

/// The authority may collect removed repos from the writer set once their
/// removal is at least 72 hours old (0016 beta, §The sync boundary). A
/// removal's age is its space revision, a TID. Collection happens as the
/// writer set is next written to; live writers, and recent removals, stay.
#[tokio::test]
async fn removed_writers_are_collected_after_72_hours() {
    let (_dir, store) = store().await;
    let uri = space().uri();
    for did in ["did:plc:old", "did:plc:live", "did:plc:recent"] {
        store
            .upsert_writer(&uri, did, "3kwriterrev", None)
            .await
            .unwrap();
    }
    store
        .remove_writer(&uri, "did:plc:old")
        .await
        .unwrap()
        .unwrap();
    // The removal took place 73 hours ago.
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as usize
        - 73 * 3600 * 1_000_000;
    let old_rev = TID::from_time(micros, 0).to_string();
    let aged_uri = uri.clone();
    store
        .db
        .run(move |conn| {
            conn.execute(
                "UPDATE space_writer SET space_rev = ?2 WHERE space_uri = ?1 AND did = 'did:plc:old'",
                params![aged_uri, old_rev],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    store
        .remove_writer(&uri, "did:plc:recent")
        .await
        .unwrap()
        .unwrap();

    // The next write to the writer set collects the old removal only.
    store
        .upsert_writer(&uri, "did:plc:live", "3kwriterrev2", None)
        .await
        .unwrap();
    let mut feed: Vec<(String, bool)> = store
        .list_writer_feed(&uri, 100, None)
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.writer.did, row.removed))
        .collect();
    feed.sort();
    assert_eq!(
        feed,
        vec![
            ("did:plc:live".to_string(), false),
            ("did:plc:recent".to_string(), true),
        ]
    );
}

/// A space deleted before its first write is gone to every read gate, under
/// the one name its read lexicons declare.
///
/// `delete_space` always flags `space_def`, but its `space_repo` update
/// touches no row when the authority never wrote to the space. While the two
/// gates each kept their own deleted check, such a space was `SpaceDeleted` to
/// `readable_repo_state` and `RepoNotFound` to `live_repo_state` — so
/// `listRecords` and `getLatestCommit` disagreed about whether it was gone.
///
/// Both answer `RepoNotFound` now. None of the seven read lexicons declares
/// `SpaceDeleted`, so the gate raises the declared name rather than leaving
/// each handler to translate. The write paths still raise `SpaceDeleted`,
/// which `repo_lifecycle_flags_and_listing` pins.
///
/// Raised by `anarres-llm` on #391.
#[tokio::test]
async fn an_unwritten_space_is_deleted_to_both_read_gates() {
    let (_dir, store) = store().await;
    let space = space();
    let uri = space.uri();
    store
        .create_space(
            &space,
            SpacePolicy::Memberspace(Default::default()),
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap();

    // Nothing is written, so `space_repo` has no row to flag.
    store.delete_space(&uri).await.unwrap();
    assert!(store.repo_state(&uri).await.unwrap().is_none());

    for err in [
        store.readable_repo_state(&uri).await.unwrap_err(),
        store.live_repo_state(&uri).await.unwrap_err(),
    ] {
        assert!(
            matches!(
                err.downcast_ref::<SpaceStoreError>(),
                Some(SpaceStoreError::RepoNotFound(_))
            ),
            "{err:?}"
        );
    }

    // The write path keeps the deleted-specific name: `applyWrites` does not
    // go through the read gate, and `authorizeSpaceSync` -- the one method
    // whose lexicon declares `SpaceDeleted` -- is how a space's retirement is
    // announced.
    let err = store
        .apply_writes(
            &space,
            vec![create("a", "no")],
            vec![],
            DEFAULT_OPLOG_WINDOW,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<SpaceStoreError>(),
            Some(SpaceStoreError::SpaceDeleted(_))
        ),
        "{err:?}"
    );
}
