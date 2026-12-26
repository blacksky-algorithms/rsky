//! Indexer integration tests
//!
//! These tests verify end-to-end indexing from backfill through postgres writes.
//! Each test uses an isolated fjall database via `TempDir` and shares a `PostgreSQL` database.
//!
//! Run with: `DATABASE_URL=... cargo test --lib indexer::tests`

#[cfg(test)]
mod handle_resolution_batch {
    use crate::indexer::IndexerManager;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn dids() -> Vec<String> {
        (0..10).map(|i| format!("did:plc:{i}")).collect()
    }

    #[tokio::test]
    async fn resolves_every_did_when_not_stopped() {
        let started = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&started);
        let resolve = move |did: String| {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Some(did.ends_with(['0', '2', '4', '6', '8']))
            }
        };

        let outcome =
            IndexerManager::drive_handle_resolution_batch(dids(), 3, resolve, || false).await;

        assert_eq!(outcome, (5, false));
        assert_eq!(started.load(Ordering::SeqCst), 10);
    }

    #[tokio::test]
    async fn stop_cuts_the_batch_short_without_seeding_more() {
        let stop = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicUsize::new(0));
        let (counter, trigger) = (Arc::clone(&started), Arc::clone(&stop));
        let resolve = move |_did: String| {
            let counter = Arc::clone(&counter);
            let trigger = Arc::clone(&trigger);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                trigger.store(true, Ordering::SeqCst);
                Some(true)
            }
        };

        let outcome =
            IndexerManager::drive_handle_resolution_batch(dids(), 3, resolve, move || {
                stop.load(Ordering::SeqCst)
            })
            .await;

        assert_eq!(outcome, (1, true));
        assert!(started.load(Ordering::SeqCst) <= 3);
    }
}

#[cfg(test)]
mod indexer_tests {
    use crate::backfiller::BackfillerManager;
    use crate::indexer::IndexerManager;
    use crate::storage::Storage;
    use crate::types::{BackfillJob, LabelEvent, WriteAction};
    use deadpool_postgres::Pool;
    use std::sync::Arc;
    use tempfile::TempDir;

    fn setup_test_storage() -> (Storage, TempDir) {
        let temp_dir = TempDir::with_prefix("indexer_test_").unwrap();
        let db_path = temp_dir.path().join("test_db");
        let storage = Storage::new(Some(db_path)).unwrap();
        (storage, temp_dir)
    }

    fn setup_test_pool() -> Pool {
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });

        crate::config::create_pg_pool(&database_url, crate::config::pg_pool_config(16))
            .expect("test pool builds")
    }

    async fn cleanup_test_data(pool: &Pool, did: &str) {
        let client = pool.get().await.unwrap();

        let tables = [
            "post",
            "like",
            "follow",
            "repost",
            "actor_block",
            "profile",
            "feed_generator",
            "list",
            "list_item",
            "list_block",
            "starter_pack",
            "labeler",
            "thread_gate",
            "post_gate",
            "chat_declaration",
            "notif_declaration",
            "status",
            "verification",
            "notification",
            "calendar_event",
            "calendar_rsvp",
        ];

        // Stored delete revisions would refuse the next run's creates.
        for (table, column) in [
            ("graph_revision", "uri"),
            ("graph_duplicate", "uri"),
            ("graph_export", "did"),
        ] {
            let query = format!("DELETE FROM wintermute.{table} WHERE strpos({column}, $1) > 0");
            client.execute(&query, &[&did]).await.unwrap();
        }

        // post_agg is keyed by post uri, so it must go before the posts do.
        drop(
            client
                .execute(
                    "DELETE FROM post_agg WHERE uri IN (SELECT uri FROM post WHERE creator = $1)",
                    &[&did],
                )
                .await,
        );

        // One DELETE per candidate column: a single OR query fails outright on
        // tables that lack any one of these columns, silently deleting nothing.
        // Table names are quoted ("like" is a reserved word).
        for table in &tables {
            for column in ["creator", "did", "author"] {
                let query = format!("DELETE FROM \"{table}\" WHERE {column} = $1");
                drop(client.execute(&query, &[&did]).await);
            }
        }

        drop(
            client
                .execute(
                    "DELETE FROM feed_item WHERE \"originatorDid\" = $1",
                    &[&did],
                )
                .await,
        );
        drop(
            client
                .execute("DELETE FROM record WHERE did = $1", &[&did])
                .await,
        );
        drop(
            client
                .execute("DELETE FROM profile_agg WHERE did = $1", &[&did])
                .await,
        );
    }

    #[test]
    fn test_write_action_serialization() {
        let create = WriteAction::Create;
        let json = serde_json::to_string(&create).unwrap();
        assert!(json.contains("Create"));

        let update = WriteAction::Update;
        let json = serde_json::to_string(&update).unwrap();
        assert!(json.contains("Update"));

        let delete = WriteAction::Delete;
        let json = serde_json::to_string(&delete).unwrap();
        assert!(json.contains("Delete"));
    }

    #[tokio::test]
    async fn test_index_job_processing() {
        let (storage, _dir) = setup_test_storage();
        let pool = setup_test_pool();
        let test_did = "did:plc:w4xbfzo7kqfes5zb7r6qv3rw";

        cleanup_test_data(&pool, test_did).await;

        let job = BackfillJob {
            did: test_did.to_owned(),
            retry_count: 0,
            priority: false,
        };

        let http_client = rsky_identity::safe_fetch::SafeClient::new(
            rsky_identity::safe_fetch::NetworkPolicy::PERMISSIVE,
            std::time::Duration::from_secs(60),
        )
        .unwrap();

        tracing::info!("processing backfill job for {test_did}");
        let result =
            BackfillerManager::process_job(&storage, &http_client, &dashmap::DashMap::new(), &job)
                .await;

        assert!(result.is_ok(), "backfill job failed: {:?}", result.err());

        let queue_len = storage.firehose_backfill_len().unwrap();
        tracing::info!("backfill complete, {queue_len} records enqueued for indexing");
        assert!(queue_len > 0, "expected the repo to enqueue records");

        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let indexer = IndexerManager::new(Arc::new(storage), &database_url).unwrap();

        let mut processed = 0;
        let batch_size = 100;
        let mut consecutive_empty = 0;

        while consecutive_empty < 3 {
            let mut batch_processed = 0;

            for _ in 0..batch_size {
                match indexer.storage.dequeue_firehose_backfill() {
                    Ok(Some((key, index_job))) => {
                        let result =
                            IndexerManager::process_job(&indexer.pool_backfill, &index_job, false)
                                .await;

                        match result {
                            Ok(()) => {
                                drop(indexer.storage.remove_firehose_backfill(&key));
                                batch_processed += 1;
                            }
                            Err(e) => {
                                tracing::error!("index job failed for {}: {e:?}", index_job.uri);
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::error!("dequeue failed: {e}");
                        break;
                    }
                }
            }

            processed += batch_processed;

            if batch_processed == 0 {
                consecutive_empty += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            } else {
                consecutive_empty = 0;
            }

            if processed > 0 && processed % 1000 == 0 {
                tracing::info!("processed {processed} index jobs");
            }
        }

        tracing::info!("indexing complete, {processed} records indexed");

        #[allow(clippy::cast_precision_loss)]
        let success_rate = (f64::from(processed) / queue_len as f64) * 100.0;
        tracing::info!("indexing success rate: {success_rate:.2}%");

        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let min_expected = (queue_len as f64 * 0.99) as usize;

        assert!(
            success_rate >= 99.0,
            "expected at least 99% of records to be indexed ({min_expected} records), but only {success_rate:.2}% were successful ({processed} / {queue_len})"
        );

        let client = pool.get().await.unwrap();

        let record_count: i64 = client
            .query_one("SELECT COUNT(*) FROM record WHERE did = $1", &[&test_did])
            .await
            .unwrap()
            .get(0);
        tracing::info!("records in generic table: {record_count}");

        let notification_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM notification WHERE author = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .get(0);
        tracing::info!("notifications created: {notification_count}");

        assert_eq!(
            record_count,
            i64::try_from(queue_len).expect("queue_len should fit in i64"),
            "expected all {queue_len} records in generic record table, found {record_count}"
        );

        let post_count: i64 = client
            .query_one("SELECT COUNT(*) FROM post WHERE creator = $1", &[&test_did])
            .await
            .unwrap()
            .get(0);
        tracing::info!("posts indexed: {post_count}");
        assert!(post_count > 0, "expected posts to be indexed");

        let like_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM \"like\" WHERE creator = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .get(0);
        tracing::info!("likes indexed: {like_count}");

        let follow_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM follow WHERE creator = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .get(0);
        tracing::info!("follows indexed: {follow_count}");

        let repost_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM repost WHERE creator = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .get(0);
        tracing::info!("reposts indexed: {repost_count}");

        let block_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM actor_block WHERE creator = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .get(0);
        tracing::info!("blocks indexed: {block_count}");

        let list_count: i64 = client
            .query_one("SELECT COUNT(*) FROM list WHERE creator = $1", &[&test_did])
            .await
            .unwrap()
            .get(0);
        tracing::info!("lists indexed: {list_count}");

        let list_item_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM list_item WHERE creator = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .get(0);
        tracing::info!("list items indexed: {list_item_count}");

        let feed_gen_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM feed_generator WHERE creator = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .get(0);
        tracing::info!("feed generators indexed: {feed_gen_count}");

        let profile_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM profile WHERE creator = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .get(0);
        tracing::info!("profiles indexed: {profile_count}");

        assert_eq!(profile_count, 1, "expected exactly 1 profile record");

        // Each table keeps one row per subject key, so a repo holding two
        // records for the same subject indexes to a single row.
        let subject = "json::jsonb->>'subject'";
        let subject_uri = "json::jsonb->'subject'->>'uri'";
        let list_subject = "(json::jsonb->>'list') || ' ' || (json::jsonb->>'subject')";
        for (collection, key, indexed) in [
            ("app.bsky.feed.post", "uri", post_count),
            ("app.bsky.feed.like", subject_uri, like_count),
            ("app.bsky.graph.follow", subject, follow_count),
            ("app.bsky.feed.repost", subject_uri, repost_count),
            ("app.bsky.graph.block", subject, block_count),
            ("app.bsky.graph.list", "uri", list_count),
            ("app.bsky.graph.listitem", list_subject, list_item_count),
            ("app.bsky.feed.generator", "uri", feed_gen_count),
            ("app.bsky.actor.profile", "uri", profile_count),
        ] {
            let queued: i64 = client
                .query_one(
                    &format!(
                        "SELECT COUNT(DISTINCT {key}) FROM record WHERE did = $1 AND uri LIKE $2"
                    ),
                    &[&test_did, &format!("at://{test_did}/{collection}/%")],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(
                indexed, queued,
                "expected every {collection} record to be indexed ({queued} queued, {indexed} indexed)"
            );
        }

        let profile_agg: Option<(i64, i64, i64)> = client
            .query_opt(
                "SELECT \"followersCount\", \"followsCount\", \"postsCount\" FROM profile_agg WHERE did = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .map(|row| (row.get(0), row.get(1), row.get(2)));

        if let Some((followers, follows, posts)) = profile_agg {
            tracing::info!(
                "profile_agg for {test_did}: followers={followers}, follows={follows}, posts={posts}"
            );
            assert_eq!(
                posts, post_count,
                "profile_agg postsCount should match post count"
            );
        } else {
            tracing::warn!("profile_agg not found for {test_did}");
        }

        let post_agg_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM post_agg WHERE uri LIKE $1",
                &[&format!("at://{test_did}/%")],
            )
            .await
            .unwrap()
            .get(0);
        tracing::info!("post_agg entries for {test_did}: {post_agg_count}");

        cleanup_test_data(&pool, test_did).await;
    }

    #[tokio::test]
    async fn test_notification_creation() {
        let (storage, _dir) = setup_test_storage();
        let pool = setup_test_pool();
        // Use a different DID to avoid interfering with test_index_job_processing
        let test_did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";

        cleanup_test_data(&pool, test_did).await;

        let job = BackfillJob {
            did: test_did.to_owned(),
            retry_count: 0,
            priority: false,
        };

        let http_client = rsky_identity::safe_fetch::SafeClient::new(
            rsky_identity::safe_fetch::NetworkPolicy::PERMISSIVE,
            std::time::Duration::from_secs(60),
        )
        .unwrap();

        let result =
            BackfillerManager::process_job(&storage, &http_client, &dashmap::DashMap::new(), &job)
                .await;
        assert!(result.is_ok());

        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let indexer = IndexerManager::new(Arc::new(storage), &database_url).unwrap();

        let batch_size = 100;

        loop {
            let mut batch_processed = 0;

            for _ in 0..batch_size {
                match indexer.storage.dequeue_firehose_backfill() {
                    Ok(Some((key, index_job))) => {
                        let result =
                            IndexerManager::process_job(&indexer.pool_backfill, &index_job, false)
                                .await;

                        if result.is_ok() {
                            drop(indexer.storage.remove_firehose_backfill(&key));
                            batch_processed += 1;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }

            if batch_processed == 0 {
                break;
            }
        }

        let client = pool.get().await.unwrap();

        let notification_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM notification WHERE author = $1",
                &[&test_did],
            )
            .await
            .unwrap()
            .get(0);

        tracing::info!("notifications created: {notification_count}");

        cleanup_test_data(&pool, test_did).await;
    }

    #[tokio::test]
    async fn test_valid_uri_processing() {
        let pool = setup_test_pool();

        let valid_job = crate::types::IndexJob {
            uri: "at://did:plc:test/app.bsky.feed.post/valid123".to_owned(),
            cid: "bafytest".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({"text": "test", "createdAt": "2024-01-01T00:00:00Z"})),
            indexed_at: chrono::Utc::now().to_rfc3339(),
            rev: "test".to_owned(),
            provenance: None,
        };

        let result = IndexerManager::process_job(&pool, &valid_job, false).await;
        assert!(
            result.is_ok(),
            "expected valid URI to succeed: {:?}",
            result.err()
        );

        let client = pool.get().await.unwrap();
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM post WHERE creator = 'did:plc:test'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 1, "expected post to be inserted");

        drop(
            client
                .execute("DELETE FROM post WHERE creator = 'did:plc:test'", &[])
                .await,
        );
        drop(
            client
                .execute("DELETE FROM record WHERE did = 'did:plc:test'", &[])
                .await,
        );
    }

    // =============================================================================
    // LABELS INDEXING TESTS
    // =============================================================================

    async fn cleanup_test_labels(pool: &Pool, src: &str) {
        let client = pool.get().await.unwrap();
        drop(
            client
                .execute("DELETE FROM label WHERE src = $1", &[&src])
                .await,
        );
    }

    #[tokio::test]
    async fn test_label_indexing_single_label() {
        let pool = setup_test_pool();
        let test_src = "did:plc:test_labeler_single";
        let test_uri = "at://did:plc:user123/app.bsky.feed.post/abc123";

        cleanup_test_labels(&pool, test_src).await;

        let label_event = crate::types::LabelEvent {
            seq: 1000,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "spam".to_owned(),
                neg: false,
                cts: "2025-01-20T10:00:00Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event).await;
        assert!(result.is_ok(), "label indexing should succeed: {result:?}");

        let client = pool.get().await.unwrap();
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND uri = $2 AND cid = '' AND val = $3",
                &[&test_src, &test_uri, &"spam"],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 1, "expected label to be inserted");

        // Verify the label data
        let row = client
            .query_one(
                "SELECT src, uri, val, cts, neg FROM label WHERE src = $1 AND cid = ''",
                &[&test_src],
            )
            .await
            .unwrap();

        let src: String = row.get(0);
        let uri: String = row.get(1);
        let val: String = row.get(2);
        let cts: String = row.get(3);
        let neg: bool = row.get(4);

        assert_eq!(src, test_src);
        assert_eq!(uri, test_uri);
        assert_eq!(val, "spam");
        assert_eq!(cts, "2025-01-20T10:00:00Z");
        assert!(!neg, "expected neg to be false");

        cleanup_test_labels(&pool, test_src).await;
    }

    #[tokio::test]
    async fn test_label_indexing_multiple_labels() {
        let pool = setup_test_pool();
        let test_src = "did:plc:test_labeler_multi";

        cleanup_test_labels(&pool, test_src).await;

        let label_event = crate::types::LabelEvent {
            seq: 2000,
            labels: vec![
                crate::types::Label {
                    src: test_src.to_owned(),
                    uri: "at://did:plc:user1/app.bsky.feed.post/post1".to_owned(),
                    cid: None,
                    val: "spam".to_owned(),
                    neg: false,
                    cts: "2025-01-20T10:00:00Z".to_owned(),
                    exp: None,
                },
                crate::types::Label {
                    src: test_src.to_owned(),
                    uri: "at://did:plc:user2/app.bsky.feed.post/post2".to_owned(),
                    cid: None,
                    val: "nsfw".to_owned(),
                    neg: false,
                    cts: "2025-01-20T10:01:00Z".to_owned(),
                    exp: None,
                },
                crate::types::Label {
                    src: test_src.to_owned(),
                    uri: "at://did:plc:user3/app.bsky.feed.post/post3".to_owned(),
                    cid: None,
                    val: "porn".to_owned(),
                    neg: false,
                    cts: "2025-01-20T10:02:00Z".to_owned(),
                    exp: None,
                },
            ],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event).await;
        assert!(result.is_ok());

        let client = pool.get().await.unwrap();
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND cid = ''",
                &[&test_src],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 3, "expected all 3 labels to be inserted");

        // Verify each label
        let spam_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND cid = '' AND val = 'spam'",
                &[&test_src],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(spam_count, 1);

        let nsfw_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND cid = '' AND val = 'nsfw'",
                &[&test_src],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(nsfw_count, 1);

        let porn_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND cid = '' AND val = 'porn'",
                &[&test_src],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(porn_count, 1);

        cleanup_test_labels(&pool, test_src).await;
    }

    #[tokio::test]
    async fn test_label_indexing_upsert_behavior() {
        let pool = setup_test_pool();
        let test_src = "did:plc:test_labeler_upsert";
        let test_uri = "at://did:plc:user/app.bsky.feed.post/test";

        cleanup_test_labels(&pool, test_src).await;

        // First insert
        let label_event1 = crate::types::LabelEvent {
            seq: 3000,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "spam".to_owned(),
                neg: false,
                cts: "2025-01-20T10:00:00Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event1).await;
        assert!(result.is_ok());

        let client = pool.get().await.unwrap();
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND cid = ''",
                &[&test_src],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 1);

        // Second insert (same label, updated timestamp) - should upsert
        let label_event2 = crate::types::LabelEvent {
            seq: 3001,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "spam".to_owned(),
                neg: false,
                cts: "2025-01-20T11:00:00Z".to_owned(), // Different timestamp
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event2).await;
        assert!(result.is_ok());

        // Should still be 1 row (upserted, not inserted)
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND cid = ''",
                &[&test_src],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 1, "expected label to be upserted, not duplicated");

        // Verify the timestamp was updated
        let cts: String = client
            .query_one(
                "SELECT cts FROM label WHERE src = $1 AND uri = $2 AND cid = '' AND val = $3",
                &[&test_src, &test_uri, &"spam"],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(cts, "2025-01-20T11:00:00Z", "timestamp should be updated");

        cleanup_test_labels(&pool, test_src).await;
    }

    #[tokio::test]
    async fn test_label_indexing_multiple_labelers_same_uri() {
        let pool = setup_test_pool();
        let test_src1 = "did:plc:labeler1";
        let test_src2 = "did:plc:labeler2";
        let test_uri = "at://did:plc:user/app.bsky.feed.post/shared";

        cleanup_test_labels(&pool, test_src1).await;
        cleanup_test_labels(&pool, test_src2).await;

        // Label from first labeler
        let label_event1 = crate::types::LabelEvent {
            seq: 4000,
            labels: vec![crate::types::Label {
                src: test_src1.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "spam".to_owned(),
                neg: false,
                cts: "2025-01-20T10:00:00Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event1).await;
        assert!(result.is_ok());

        // Label from second labeler (same URI, same val)
        let label_event2 = crate::types::LabelEvent {
            seq: 4001,
            labels: vec![crate::types::Label {
                src: test_src2.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "spam".to_owned(),
                neg: false,
                cts: "2025-01-20T10:01:00Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event2).await;
        assert!(result.is_ok());

        let client = pool.get().await.unwrap();
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE uri = $1 AND cid = ''",
                &[&test_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            count, 2,
            "expected 2 labels (different labelers can label same URI)"
        );

        cleanup_test_labels(&pool, test_src1).await;
        cleanup_test_labels(&pool, test_src2).await;
    }

    #[tokio::test]
    async fn test_label_indexing_different_vals_same_labeler_uri() {
        let pool = setup_test_pool();
        let test_src = "did:plc:labeler_multival";
        let test_uri = "at://did:plc:user/app.bsky.feed.post/multival";

        cleanup_test_labels(&pool, test_src).await;

        // First label: spam
        let label_event1 = crate::types::LabelEvent {
            seq: 5000,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "spam".to_owned(),
                neg: false,
                cts: "2025-01-20T10:00:00Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event1).await;
        assert!(result.is_ok());

        // Second label: nsfw (different val)
        let label_event2 = crate::types::LabelEvent {
            seq: 5001,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "nsfw".to_owned(),
                neg: false,
                cts: "2025-01-20T10:01:00Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event2).await;
        assert!(result.is_ok());

        let client = pool.get().await.unwrap();
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND uri = $2 AND cid = ''",
                &[&test_src, &test_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            count, 2,
            "expected 2 labels (same labeler can apply different vals to same URI)"
        );

        cleanup_test_labels(&pool, test_src).await;
    }

    #[tokio::test]
    async fn test_label_storage_and_indexing_roundtrip() {
        let (storage, _dir) = setup_test_storage();
        let pool = setup_test_pool();
        let test_src = "did:plc:labeler_roundtrip";

        cleanup_test_labels(&pool, test_src).await;

        // Create and enqueue label event
        let label_event = crate::types::LabelEvent {
            seq: 6000,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: "at://did:plc:user/app.bsky.feed.post/roundtrip".to_owned(),
                cid: None,
                val: "spam".to_owned(),
                neg: false,
                cts: "2025-01-20T10:00:00Z".to_owned(),
                exp: None,
            }],
        };

        // Enqueue
        storage.enqueue_label_live(&label_event).unwrap();
        assert!(storage.label_live_len().unwrap() > 0);

        // Dequeue
        let dequeued = storage.dequeue_label_live().unwrap();
        assert!(dequeued.is_some());

        let (key, retrieved_event) = dequeued.unwrap();
        assert_eq!(retrieved_event.seq, label_event.seq);

        // Index the label
        let result = IndexerManager::process_label_event(&pool, &retrieved_event).await;
        assert!(result.is_ok());

        // Remove from queue
        storage.remove_label_live(&key).unwrap();

        // Verify in database
        let client = pool.get().await.unwrap();
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND cid = ''",
                &[&test_src],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 1, "label should be in database");

        cleanup_test_labels(&pool, test_src).await;
    }

    #[tokio::test]
    async fn test_label_negation() {
        let pool = setup_test_pool();
        let test_src = "did:plc:test_labeler_negation";
        let test_uri = "did:plc:user_negation_test";

        cleanup_test_labels(&pool, test_src).await;

        // First: apply a takedown label
        let label_event1 = crate::types::LabelEvent {
            seq: 8000,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "!takedown".to_owned(),
                neg: false,
                cts: "2025-01-20T10:00:00Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event1).await;
        assert!(result.is_ok());

        // Verify label exists with neg=false
        let client = pool.get().await.unwrap();
        let row = client
            .query_one(
                "SELECT neg FROM label WHERE src = $1 AND uri = $2 AND cid = '' AND val = '!takedown'",
                &[&test_src, &test_uri],
            )
            .await
            .unwrap();
        let neg: bool = row.get(0);
        assert!(!neg, "initial label should have neg=false");

        // Second: negate the takedown label
        let label_event2 = crate::types::LabelEvent {
            seq: 8001,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "!takedown".to_owned(),
                neg: true,
                cts: "2025-01-20T11:00:00Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event2).await;
        assert!(result.is_ok());

        // Verify label now has neg=true (upserted, not duplicated)
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND uri = $2 AND cid = '' AND val = '!takedown'",
                &[&test_src, &test_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 1, "should still be 1 row after negation");

        let row = client
            .query_one(
                "SELECT neg, cts FROM label WHERE src = $1 AND uri = $2 AND cid = '' AND val = '!takedown'",
                &[&test_src, &test_uri],
            )
            .await
            .unwrap();
        let neg: bool = row.get(0);
        let cts: String = row.get(1);
        assert!(neg, "neg should be true after negation");
        assert_eq!(cts, "2025-01-20T11:00:00Z", "cts should be updated");

        cleanup_test_labels(&pool, test_src).await;
    }

    #[tokio::test]
    async fn test_label_negation_cid_mismatch() {
        // When a negation arrives with a different CID than the original label,
        // the original should still be negated. This is the scenario that caused
        // The Green List takedown to persist even after Bluesky restored the list.
        let pool = setup_test_pool();
        let test_src = "did:plc:test_labeler_cid_mismatch";
        let test_uri = "at://did:plc:test_user/app.bsky.graph.list/cid_mismatch_test";

        cleanup_test_labels(&pool, test_src).await;

        // Apply a takedown label with empty CID
        let label_event1 = crate::types::LabelEvent {
            seq: 9000,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: test_uri.to_owned(),
                cid: None,
                val: "!takedown".to_owned(),
                neg: false,
                cts: "2025-02-05T21:00:00Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event1).await;
        assert!(result.is_ok());

        // Negate with a DIFFERENT CID (this is what Bluesky's moderation does)
        let label_event2 = crate::types::LabelEvent {
            seq: 9001,
            labels: vec![crate::types::Label {
                src: test_src.to_owned(),
                uri: test_uri.to_owned(),
                cid: Some("bafyreidtaceuvwlkvtbrgjeite7jegu3zxwxoqpk7rsnj7ty6jpfnmp7uq".to_owned()),
                val: "!takedown".to_owned(),
                neg: true,
                cts: "2025-02-05T21:28:14.424Z".to_owned(),
                exp: None,
            }],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event2).await;
        assert!(result.is_ok());

        let client = pool.get().await.unwrap();

        // The original empty-CID label should now be negated
        let row = client
            .query_one(
                "SELECT neg FROM label WHERE src = $1 AND uri = $2 AND cid = '' AND val = '!takedown'",
                &[&test_src, &test_uri],
            )
            .await
            .unwrap();
        let neg: bool = row.get(0);
        assert!(
            neg,
            "original empty-CID label should be negated when negation arrives with different CID"
        );

        // The negation row itself should also exist with neg=true
        let neg_row = client
            .query_one(
                "SELECT neg FROM label WHERE src = $1 AND uri = $2 AND cid = 'bafyreidtaceuvwlkvtbrgjeite7jegu3zxwxoqpk7rsnj7ty6jpfnmp7uq' AND val = '!takedown'",
                &[&test_src, &test_uri],
            )
            .await
            .unwrap();
        let neg2: bool = neg_row.get(0);
        assert!(neg2, "negation row should have neg=true");

        // Both rows should have neg=true -- no active takedown remains
        let active_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM label WHERE src = $1 AND uri = $2 AND val = '!takedown' AND neg = false",
                &[&test_src, &test_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            active_count, 0,
            "no active (neg=false) takedown labels should remain"
        );

        cleanup_test_labels(&pool, test_src).await;
    }

    #[tokio::test]
    async fn test_label_indexing_empty_labels_array() {
        let pool = setup_test_pool();

        // Label event with empty labels array - should succeed without error
        let label_event = crate::types::LabelEvent {
            seq: 7000,
            labels: vec![],
        };

        let result = IndexerManager::process_label_event(&pool, &label_event).await;
        assert!(
            result.is_ok(),
            "empty labels array should succeed without error"
        );
    }

    #[tokio::test]
    #[ignore] // Ignored by default, run with: cargo test -- --ignored test_live_label_stream
    async fn test_live_label_stream_integration() {
        use futures::stream::StreamExt;
        use tokio::time::{Duration, timeout};
        use tokio_tungstenite::connect_async;

        // Initialize tracing for test output
        drop(
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::from_default_env()
                        .add_directive(tracing::Level::INFO.into()),
                )
                .with_test_writer()
                .try_init(),
        );

        let (storage, _dir) = setup_test_storage();
        let pool = setup_test_pool();
        let test_src = "did:plc:live_integration_test";

        cleanup_test_labels(&pool, test_src).await;

        // Connect to live atproto.africa label stream
        let url = "wss://atproto.africa/xrpc/com.atproto.label.subscribeLabels";
        tracing::info!("connecting to live label stream: {url}");

        let (ws_stream, _) = connect_async(url)
            .await
            .expect("failed to connect to atproto.africa");

        let (_, mut read) = ws_stream.split();

        // Collect labels for 5 seconds
        let mut label_events = Vec::new();
        let mut total_labels = 0;

        tracing::info!("listening to label stream for 5 seconds...");
        let mut message_count = 0;
        let collection_result = timeout(Duration::from_secs(5), async {
            while let Some(msg_result) = read.next().await {
                message_count += 1;
                match msg_result {
                    Ok(msg) => {
                        tracing::info!("received message #{}: {:?}", message_count, msg);
                        if let tokio_tungstenite::tungstenite::Message::Binary(data) = msg {
                            tracing::info!("binary message size: {} bytes", data.len());
                            match crate::ingester::labels::parse_label_message(&data) {
                                Ok(Some(label_event)) => {
                                    total_labels += label_event.labels.len();
                                    label_events.push(label_event);
                                    tracing::info!(
                                        "successfully parsed label event with {} labels (total so far: {})",
                                        label_events.last().unwrap().labels.len(),
                                        total_labels
                                    );
                                }
                                Ok(None) => {
                                    tracing::info!("binary message was not a label event (different message type)");
                                }
                                Err(e) => {
                                    tracing::error!("failed to parse label message: {}", e);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!("websocket error: {}", e);
                        break;
                    }
                }
            }
        })
        .await;

        // Timeout is expected (we want to disconnect after 5 seconds)
        drop(collection_result);

        tracing::info!(
            "disconnected from stream. received {} messages total, {} label events with {} total labels",
            message_count,
            label_events.len(),
            total_labels
        );

        if total_labels == 0 {
            tracing::warn!("no labels received from stream - skipping rest of test");
            return;
        }

        // Enqueue all label events to storage
        for label_event in &label_events {
            storage
                .enqueue_label_live(label_event)
                .expect("failed to enqueue label event");
        }

        let queue_len = storage
            .label_live_len()
            .expect("failed to get queue length");
        assert_eq!(
            queue_len,
            label_events.len(),
            "queue should contain all label events"
        );

        tracing::info!("enqueued {} label events to storage", label_events.len());

        // Process all labels through the indexer
        let mut processed_count = 0;
        while let Ok(Some((key, label_event))) = storage.dequeue_label_live() {
            let result = IndexerManager::process_label_event(&pool, &label_event).await;
            assert!(result.is_ok(), "indexing should succeed");

            storage
                .remove_label_live(&key)
                .expect("failed to remove from queue");
            processed_count += 1;
        }

        assert_eq!(
            processed_count,
            label_events.len(),
            "should process all label events"
        );

        tracing::info!("processed {} label events through indexer", processed_count);

        // Count labels in database
        let client = pool.get().await.expect("failed to get db client");

        // We need to count labels from all sources since we don't control which labeler sent them
        let db_label_count: i64 = client
            .query_one("SELECT COUNT(*) FROM label WHERE cid = ''", &[])
            .await
            .expect("failed to query label count")
            .get(0);

        tracing::info!(
            "database contains {} labels after indexing (expected at least {})",
            db_label_count,
            total_labels
        );

        // The database should have at least as many labels as we received
        // (may have more if labels were already in the database)
        assert!(
            db_label_count >= i64::try_from(total_labels).unwrap(),
            "database should contain at least {total_labels} labels, found {db_label_count}"
        );

        // Clean up - remove test labels
        // Note: We can't reliably clean up all labels we inserted since we don't know
        // which labeler DIDs were in the stream, so we'll just clean up what we can identify
        tracing::info!("integration test complete - received and indexed {total_labels} labels");
    }

    #[tokio::test]
    async fn test_firehose_live_pipeline() {
        use crate::ingester::IngesterManager;
        use crate::types::{CommitData, FirehoseEvent, IndexJob, RepoOp};

        // Initialize tracing
        drop(tracing_subscriber::fmt().with_env_filter("info").try_init());

        let (storage, _dir) = setup_test_storage();
        let pool = setup_test_pool();
        let test_did = "did:plc:firehoselivetest";

        // Cleanup any existing test data
        cleanup_test_data(&pool, test_did).await;

        tracing::info!("starting firehose_live pipeline test");

        // Step 1: Create a firehose event with operations
        let event = FirehoseEvent {
            seq: 99999,
            did: test_did.to_owned(),
            time: chrono::Utc::now().to_rfc3339(),
            kind: "commit".to_owned(),
            commit: Some(CommitData {
                cid: None,

                rev: "test-rev-live".to_owned(),
                ops: vec![
                    RepoOp {
                        action: "create".to_owned(),
                        path: "app.bsky.feed.post/testpost1".to_owned(),
                        cid: Some(
                            "bafyreihzwnyumvubacqyflkxpsejegc6sxwkcaxv3iwm3lrn3x45gxkioa"
                                .to_owned(),
                        ),
                    },
                    RepoOp {
                        action: "create".to_owned(),
                        path: "app.bsky.feed.like/testlike1".to_owned(),
                        cid: Some(
                            "bafyreihzwnyumvubacqyflkxpsejegc6sxwkcaxv3iwm3lrn3x45gxkioa"
                                .to_owned(),
                        ),
                    },
                ],
                blocks: vec![],
            }),
            identity: None,
            account: None,
        };

        // Step 2: Simulate ingester processing event (enqueue to firehose_live)
        tracing::info!("enqueuing event to firehose_live queue");
        IngesterManager::enqueue_event_for_indexing(&storage, &event)
            .await
            .expect("failed to enqueue event");

        // Verify queue has one job per operation plus the commit-progress job
        let queue_len = storage.firehose_live_len().unwrap();
        assert_eq!(queue_len, 3, "expected 3 jobs in firehose_live queue");
        tracing::info!("firehose_live queue has {queue_len} jobs");

        // Step 3: Simulate indexer dequeuing and processing jobs
        let mut processed_count = 0;

        while let Ok(Some((key, job))) = storage.dequeue_firehose_live() {
            tracing::info!("processing job: uri={}, action={:?}", job.uri, job.action);

            // For this test, we'll create minimal records directly
            // (in production, indexer would extract from CAR blocks)
            let record = match job.uri.as_str() {
                uri if uri.contains("app.bsky.feed.post") => Some(serde_json::json!({
                    "text": "Test post from firehose_live pipeline",
                    "createdAt": job.indexed_at,
                })),
                uri if uri.contains("app.bsky.feed.like") => Some(serde_json::json!({
                    "subject": {
                        "uri": "at://did:plc:test/app.bsky.feed.post/abc",
                        "cid": "bafyreihzwnyumvubacqyflkxpsejegc6sxwkcaxv3iwm3lrn3x45gxkioa"
                    },
                    "createdAt": job.indexed_at,
                })),
                _ => None,
            };

            let job_with_record = IndexJob {
                record: record.clone(),
                ..job
            };

            tracing::info!(
                "about to process job with record: uri={}, has_record={}, record={:?}",
                job_with_record.uri,
                job_with_record.record.is_some(),
                record
            );

            // Process the job through indexer
            match IndexerManager::process_job(&pool, &job_with_record, false).await {
                Ok(()) => tracing::info!("successfully processed job {}", job_with_record.uri),
                Err(e) => {
                    tracing::error!("failed to process job {}: {}", job_with_record.uri, e);
                    panic!("failed to process index job: {e}");
                }
            }

            // Remove from queue after successful processing
            storage
                .remove_firehose_live(&key)
                .expect("failed to remove job from queue");

            processed_count += 1;
        }

        assert_eq!(processed_count, 3, "expected to process 3 jobs");
        tracing::info!("processed {processed_count} jobs from firehose_live queue");

        // Step 4: Verify queue is empty
        let final_queue_len = storage.firehose_live_len().unwrap();
        assert_eq!(final_queue_len, 0, "queue should be empty after processing");

        // Step 5: Verify data was written to database
        let client = pool.get().await.expect("failed to get db client");

        let post_count: i64 = client
            .query_one("SELECT COUNT(*) FROM post WHERE creator = $1", &[&test_did])
            .await
            .expect("failed to query post count")
            .get(0);

        let like_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM \"like\" WHERE creator = $1",
                &[&test_did],
            )
            .await
            .expect("failed to query like count")
            .get(0);

        tracing::info!("database verification: {post_count} posts, {like_count} likes");

        assert_eq!(post_count, 1, "expected 1 post in database");
        assert_eq!(like_count, 1, "expected 1 like in database");

        // Cleanup
        cleanup_test_data(&pool, test_did).await;

        tracing::info!(
            "firehose_live pipeline test complete - successfully processed 2 operations end-to-end"
        );
    }

    #[tokio::test]
    async fn test_index_job_create_without_record() {
        use crate::types::{IndexJob, WriteAction};

        let pool = setup_test_pool();

        let job = IndexJob {
            uri: "at://did:plc:test/app.bsky.feed.post/123".to_owned(),
            cid: "bafytest".to_owned(),
            action: WriteAction::Create,
            record: None, // Missing record for create
            indexed_at: "2024-01-01T00:00:00Z".to_owned(),
            rev: "test".to_owned(),
            provenance: None,
        };

        let result = IndexerManager::process_job(&pool, &job, false).await;

        // Should fail with missing record error
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("missing record"),
            "unexpected error: {err_msg}"
        );
    }

    #[tokio::test]
    async fn test_index_job_delete_operation() {
        use crate::types::{IndexJob, WriteAction};

        let pool = setup_test_pool();
        let test_did = "did:plc:deletetest";
        let test_uri = format!("at://{test_did}/app.bsky.feed.post/abc123");

        // First create a post
        let create_job = IndexJob {
            uri: test_uri.clone(),
            cid: "bafytest1".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({
                "text": "Test post to be deleted",
                "createdAt": "2024-01-01T00:00:00Z"
            })),
            indexed_at: "2024-01-01T00:00:00Z".to_owned(),
            rev: "rev1".to_owned(),
            provenance: None,
        };

        IndexerManager::process_job(&pool, &create_job, false)
            .await
            .unwrap();

        // Verify post exists
        let client = pool.get().await.unwrap();
        let row = client
            .query_one("SELECT COUNT(*) FROM post WHERE uri = $1", &[&test_uri])
            .await
            .unwrap();
        let count: i64 = row.get(0);
        assert_eq!(count, 1, "post should exist before delete");

        // Now delete it
        let delete_job = IndexJob {
            uri: test_uri.clone(),
            cid: "bafytest1".to_owned(),
            action: WriteAction::Delete,
            record: None,
            indexed_at: "2024-01-01T01:00:00Z".to_owned(),
            rev: "rev2".to_owned(),
            provenance: None,
        };

        IndexerManager::process_job(&pool, &delete_job, false)
            .await
            .unwrap();

        // Verify post was deleted
        let row = client
            .query_one("SELECT COUNT(*) FROM post WHERE uri = $1", &[&test_uri])
            .await
            .unwrap();
        let count: i64 = row.get(0);
        assert_eq!(count, 0, "post should be deleted");

        // Cleanup
        cleanup_test_data(&pool, test_did).await;
    }

    #[tokio::test]
    async fn test_index_job_stale_write_detection() {
        use crate::types::{IndexJob, WriteAction};

        let pool = setup_test_pool();
        let test_did = "did:plc:staletest";
        let test_uri = format!("at://{test_did}/app.bsky.feed.post/xyz789");

        // Create initial post with rev2
        let initial_job = IndexJob {
            uri: test_uri.clone(),
            cid: "bafytest2".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({
                "text": "Newer post",
                "createdAt": "2024-01-01T00:00:00Z"
            })),
            indexed_at: "2024-01-01T00:00:00Z".to_owned(),
            rev: "rev2".to_owned(),
            provenance: None,
        };

        IndexerManager::process_job(&pool, &initial_job, false)
            .await
            .unwrap();

        // Try to write older revision (rev1)
        let stale_job = IndexJob {
            uri: test_uri.clone(),
            cid: "bafytest1".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({
                "text": "Older post",
                "createdAt": "2024-01-01T00:00:00Z"
            })),
            indexed_at: "2024-01-01T00:00:00Z".to_owned(),
            rev: "rev1".to_owned(), // Older revision,
            provenance: None,
        };

        // Should succeed but skip the stale write
        IndexerManager::process_job(&pool, &stale_job, false)
            .await
            .unwrap();

        // Verify the newer revision is still there
        let client = pool.get().await.unwrap();
        let row = client
            .query_one("SELECT rev FROM record WHERE uri = $1", &[&test_uri])
            .await
            .unwrap();
        let stored_rev: String = row.get(0);
        assert_eq!(stored_rev, "rev2", "should keep newer revision");

        // Cleanup
        cleanup_test_data(&pool, test_did).await;
    }

    // Tests for new helper functions

    #[tokio::test]
    async fn test_compacts_live_queue_only_when_drained_and_idle() {
        let (storage, _dir) = setup_test_storage();
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let manager = IndexerManager::new(Arc::new(storage), &database_url).unwrap();
        for i in 0..20 {
            let job = crate::types::IndexJob {
                uri: format!("at://did:plc:test/app.bsky.feed.post/compact{i}"),
                cid: "bafytest".to_owned(),
                action: WriteAction::Create,
                record: Some(serde_json::json!({"text": "test"})),
                indexed_at: "2024-01-01T00:00:00Z".to_owned(),
                rev: "test".to_owned(),
                provenance: None,
            };
            manager.storage.enqueue_firehose_live(&job).unwrap();
        }
        manager.storage.flush_live_queue().unwrap();

        manager.maybe_compact_live_queue(1);
        assert!(
            !manager
                .live_compaction_running
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert!(manager.storage.live_queue_disk_bytes() > 0);

        assert_eq!(
            manager
                .storage
                .dequeue_firehose_live_batch(100)
                .unwrap()
                .len(),
            20
        );
        manager.storage.flush_live_queue().unwrap();
        manager
            .live_compaction_running
            .store(true, std::sync::atomic::Ordering::Release);
        manager.maybe_compact_live_queue(1);
        tokio::task::yield_now().await;
        assert!(
            manager
                .live_compaction_running
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert!(manager.storage.live_queue_disk_bytes() > 0);
        manager
            .live_compaction_running
            .store(false, std::sync::atomic::Ordering::Release);

        manager.maybe_compact_live_queue(1);
        while manager
            .live_compaction_running
            .load(std::sync::atomic::Ordering::Acquire)
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(manager.storage.live_queue_disk_bytes(), 0);
    }

    #[tokio::test]
    async fn test_update_queue_metrics() {
        let (storage, _dir) = setup_test_storage();
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let manager = IndexerManager::new(Arc::new(storage), &database_url).unwrap();

        // Enqueue some jobs
        for i in 0..5 {
            let job = crate::types::IndexJob {
                uri: format!("at://did:plc:test/app.bsky.feed.post/test{i}"),
                cid: "bafytest".to_owned(),
                action: WriteAction::Create,
                record: Some(serde_json::json!({"text": "test"})),
                indexed_at: "2024-01-01T00:00:00Z".to_owned(),
                rev: "test".to_owned(),
                provenance: None,
            };
            manager.storage.enqueue_firehose_live(&job).unwrap();
        }

        // Call update_queue_metrics
        manager.update_queue_metrics();

        // Verify metrics were updated (can't directly access metrics, but verify it doesn't panic)
        let queue_len = manager.storage.firehose_live_len().unwrap();
        assert_eq!(queue_len, 5);
    }

    #[test]
    fn seeding_the_live_queue_recovers_jobs_behind_the_read_cursor() {
        let dir = TempDir::with_prefix("wintermute_test_").unwrap();
        let db_path = dir.path().join("test_db");
        let job = |uri: &str, action: WriteAction| crate::types::IndexJob {
            uri: uri.to_owned(),
            cid: "bafytest".to_owned(),
            action,
            record: None,
            indexed_at: "2024-01-01T00:00:00Z".to_owned(),
            rev: "test".to_owned(),
            provenance: None,
        };
        let storage = Storage::new(Some(db_path.clone())).unwrap();
        for i in 0..6 {
            let uri = format!("at://did:plc:a/app.bsky.feed.post/r{i}");
            storage
                .enqueue_firehose_live(&job(&uri, WriteAction::Create))
                .unwrap();
        }
        assert_eq!(storage.dequeue_firehose_live_batch(10).unwrap().len(), 6);
        let behind = [
            (
                "at://did:plc:a/app.bsky.feed.post/late",
                WriteAction::Create,
            ),
            (
                "at://did:plc:a/app.bsky.actor.profile/self",
                WriteAction::Update,
            ),
            (
                "at://did:plc:b/app.bsky.feed.like/late",
                WriteAction::Create,
            ),
            (
                "at://did:plc:a/app.bsky.feed.post/gone",
                WriteAction::Delete,
            ),
            ("at://did:plc:c", WriteAction::Commit),
            ("not a uri", WriteAction::Create),
        ];
        for (seq, (uri, action)) in (0u64..).zip(behind) {
            storage.insert_live_job_at(seq, &job(uri, action));
        }
        storage.persist().unwrap();
        drop(storage);

        let storage = Storage::new(Some(db_path)).unwrap();
        IndexerManager::seed_live_queue(&storage);

        assert!(storage.live_jobs_behind_open_cursor().unwrap().is_empty());
        assert_eq!(storage.firehose_live_len().unwrap(), 1);
        let requeued = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(requeued.len(), 1);
        assert_eq!(requeued[0].1.uri, "at://did:plc:a/app.bsky.feed.post/gone");
        assert!(matches!(requeued[0].1.action, WriteAction::Delete));

        let mut refetched = Vec::new();
        while let Some((_, refetch)) = storage.dequeue_backfill().unwrap() {
            assert!(refetch.priority);
            refetched.push(refetch.did);
        }
        refetched.sort();
        assert_eq!(refetched, ["did:plc:a", "did:plc:b"]);

        IndexerManager::seed_live_queue(&storage);
        assert_eq!(storage.firehose_live_len().unwrap(), 0);
        assert!(storage.dequeue_backfill().unwrap().is_none());
    }

    #[tokio::test]
    async fn test_dequeue_prioritized_jobs_empty_queues() {
        let (storage, _dir) = setup_test_storage();
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let manager = IndexerManager::new(Arc::new(storage), &database_url).unwrap();

        let (jobs, label_jobs) = manager.dequeue_prioritized_jobs();
        assert_eq!(jobs.len(), 0, "should return empty jobs vec");
        assert_eq!(label_jobs.len(), 0, "should return empty label_jobs vec");
    }

    #[tokio::test]
    async fn test_dequeue_prioritized_jobs_firehose_live_priority() {
        let (storage, _dir) = setup_test_storage();
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let manager = IndexerManager::new(Arc::new(storage), &database_url).unwrap();

        // Add jobs to both queues
        for i in 0..3 {
            let job = crate::types::IndexJob {
                uri: format!("at://did:plc:live/app.bsky.feed.post/test{i}"),
                cid: "bafylive".to_owned(),
                action: WriteAction::Create,
                record: Some(serde_json::json!({"text": "live"})),
                indexed_at: "2024-01-01T00:00:00Z".to_owned(),
                rev: "test".to_owned(),
                provenance: None,
            };
            manager.storage.enqueue_firehose_live(&job).unwrap();
        }

        for i in 0..3 {
            let job = crate::types::IndexJob {
                uri: format!("at://did:plc:backfill/app.bsky.feed.post/test{i}"),
                cid: "bafybackfill".to_owned(),
                action: WriteAction::Create,
                record: Some(serde_json::json!({"text": "backfill"})),
                indexed_at: "2024-01-01T00:00:00Z".to_owned(),
                rev: "test".to_owned(),
                provenance: None,
            };
            manager.storage.enqueue_firehose_backfill(&job).unwrap();
        }

        let (jobs, _label_jobs) = manager.dequeue_prioritized_jobs();

        // Should get firehose_live jobs first (dequeue returns same items until removed)
        assert!(!jobs.is_empty());
        // First batch should be from firehose_live
        let first_cid = &jobs[0].1.cid;
        assert_eq!(
            first_cid, "bafylive",
            "should prioritize firehose_live over backfill"
        );
    }

    #[tokio::test]
    async fn test_spawn_index_job_tasks_empty() {
        let (storage, _dir) = setup_test_storage();
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let manager = IndexerManager::new(Arc::new(storage), &database_url).unwrap();

        let tasks = manager.spawn_index_job_tasks(vec![]).await;
        assert_eq!(
            tasks.len(),
            0,
            "should return empty tasks vec for empty input"
        );
    }

    #[tokio::test]
    async fn test_handle_job_results_success() {
        let (storage, _dir) = setup_test_storage();
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let manager = IndexerManager::new(Arc::new(storage), &database_url).unwrap();

        // Enqueue a job
        let job = crate::types::IndexJob {
            uri: "at://did:plc:test123/app.bsky.feed.post/test123".to_owned(),
            cid: "bafytest".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({"text": "test"})),
            indexed_at: "2024-01-01T00:00:00Z".to_owned(),
            rev: "test".to_owned(),
            provenance: None,
        };
        manager.storage.enqueue_firehose_live(&job).unwrap();

        let (key, _) = manager.storage.dequeue_firehose_live().unwrap().unwrap();

        // Create a successful task result
        let task =
            tokio::spawn(async move { (key, crate::indexer::QueueSource::FirehoseLive, Ok(())) });

        manager.handle_job_results(vec![task]).await;

        // Verify job was removed (queue should be empty after removal)
        // Note: We can't verify directly as the queue still has items until we explicitly remove them
        // This test verifies the handler logic runs without panicking
    }

    #[tokio::test]
    async fn test_handle_job_results_failure() {
        let (storage, _dir) = setup_test_storage();
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let manager = IndexerManager::new(Arc::new(storage), &database_url).unwrap();

        // Create a failed task result
        let task = tokio::spawn(async move {
            (
                b"test_key".to_vec(),
                crate::indexer::QueueSource::FirehoseLive,
                Err(crate::types::WintermuteError::Other("test error".into())),
            )
        });

        manager.handle_job_results(vec![task]).await;

        // Verify the error was handled (this test verifies error handling doesn't panic)
        // The INDEXER_RECORDS_FAILED_TOTAL metric should be incremented
    }

    #[tokio::test]
    async fn test_process_label_event_empty() {
        let pool = setup_test_pool();

        // Empty labels list should complete without error
        let label_event = LabelEvent {
            seq: 1,
            labels: vec![],
        };
        let result = IndexerManager::process_label_event(&pool, &label_event).await;
        assert!(result.is_ok());
    }

    // Test delete operations for existing collection types
    // This tests the delete_* functions which are largely uncovered
    #[tokio::test]
    async fn test_delete_operations() {
        use crate::types::{IndexJob, WriteAction};
        use serde_json::json;

        let pool = setup_test_pool();
        let test_did = "did:plc:deleteopstest";

        cleanup_test_data(&pool, test_did).await;

        let indexed_at = chrono::Utc::now().to_rfc3339();

        // Test delete for each major collection type
        let test_collections = vec![
            (
                "app.bsky.feed.post",
                json!({"text": "test post", "createdAt": indexed_at.clone()}),
            ),
            (
                "app.bsky.feed.like",
                json!({"subject": {"uri": "at://did:plc:test/app.bsky.feed.post/abc", "cid": "bafytest"}, "createdAt": indexed_at.clone()}),
            ),
            (
                "app.bsky.graph.follow",
                json!({"subject": "did:plc:test", "createdAt": indexed_at.clone()}),
            ),
            (
                "app.bsky.feed.repost",
                json!({"subject": {"uri": "at://did:plc:test/app.bsky.feed.post/def", "cid": "bafytest"}, "createdAt": indexed_at.clone()}),
            ),
            (
                "app.bsky.graph.block",
                json!({"subject": "did:plc:blocked", "createdAt": indexed_at.clone()}),
            ),
            (
                "app.bsky.actor.profile",
                json!({"displayName": "Test Profile"}),
            ),
            (
                "app.bsky.feed.generator",
                json!({"did": test_did, "displayName": "Test Feed"}),
            ),
            (
                "app.bsky.graph.list",
                json!({"name": "Test List", "purpose": "app.bsky.graph.defs#modlist"}),
            ),
            (
                "app.bsky.graph.listitem",
                json!({"subject": "did:plc:test", "list": format!("at://{test_did}/app.bsky.graph.list/testlist")}),
            ),
        ];

        for (collection, record) in test_collections {
            let uri = format!("at://{test_did}/{collection}/testrkey");

            // First create the record
            let create_job = IndexJob {
                action: WriteAction::Create,
                uri: uri.clone(),
                cid: "bafytest123".to_owned(),
                rev: "rev1".to_owned(),
                record: Some(record),
                indexed_at: indexed_at.clone(),
                provenance: None,
            };

            let result = IndexerManager::process_job(&pool, &create_job, false).await;
            assert!(
                result.is_ok(),
                "Failed to create {collection}: {:?}",
                result.err()
            );

            // Then delete it
            let delete_job = IndexJob {
                action: WriteAction::Delete,
                uri: uri.clone(),
                cid: String::new(),
                rev: "rev2".to_owned(),
                record: None,
                indexed_at: indexed_at.clone(),
                provenance: None,
            };

            let result = IndexerManager::process_job(&pool, &delete_job, false).await;
            assert!(
                result.is_ok(),
                "Failed to delete {collection}: {:?}",
                result.err()
            );
        }

        cleanup_test_data(&pool, test_did).await;
    }

    #[tokio::test]
    async fn test_newer_collection_types() {
        use crate::types::{IndexJob, WriteAction};
        use serde_json::json;

        let pool = setup_test_pool();
        let test_did = "did:plc:newercollections";
        cleanup_test_data(&pool, test_did).await;
        let indexed_at = chrono::Utc::now().to_rfc3339();

        // Test newer collection types that were previously untested
        let test_collections = vec![
            (
                "app.bsky.graph.verification",
                json!({
                    "subject": "did:plc:verified",
                    "handle": "verified.test",
                    "displayName": "Verified User",
                    "createdAt": indexed_at.clone()
                }),
            ),
            (
                "app.bsky.graph.starterpack",
                json!({
                    "name": "Test Starter Pack",
                    "createdAt": indexed_at.clone()
                }),
            ),
            (
                "app.bsky.labeler.service",
                json!({
                    "createdAt": indexed_at.clone()
                }),
            ),
            (
                "app.bsky.feed.threadgate",
                json!({
                    "post": format!("at://{test_did}/app.bsky.feed.post/testpost"),
                    "createdAt": indexed_at.clone()
                }),
            ),
            (
                "app.bsky.feed.postgate",
                json!({
                    "post": format!("at://{test_did}/app.bsky.feed.post/testpost"),
                    "createdAt": indexed_at.clone()
                }),
            ),
            (
                "app.bsky.graph.listblock",
                json!({
                    "subject": format!("at://{test_did}/app.bsky.graph.list/testlist"),
                    "createdAt": indexed_at.clone()
                }),
            ),
        ];

        for (collection, record) in &test_collections {
            let uri = format!("at://{test_did}/{collection}/testrkey");

            // First create the record
            let create_job = IndexJob {
                action: WriteAction::Create,
                uri: uri.clone(),
                cid: "bafytest123".to_owned(),
                rev: "rev1".to_owned(),
                record: Some(record.clone()),
                indexed_at: indexed_at.clone(),
                provenance: None,
            };
            let result = IndexerManager::process_job(&pool, &create_job, false).await;
            assert!(
                result.is_ok(),
                "Failed to create {collection}: {:?}",
                result.err()
            );

            // Then delete it
            let delete_job = IndexJob {
                action: WriteAction::Delete,
                uri: uri.clone(),
                cid: String::new(),
                rev: "rev2".to_owned(),
                record: None,
                indexed_at: indexed_at.clone(),
                provenance: None,
            };
            let result = IndexerManager::process_job(&pool, &delete_job, false).await;
            assert!(
                result.is_ok(),
                "Failed to delete {collection}: {:?}",
                result.err()
            );
        }

        cleanup_test_data(&pool, test_did).await;
    }

    fn gallery_embed() -> serde_json::Value {
        let image = |cid: &str, alt: &str| {
            serde_json::json!({
                "$type": "app.bsky.embed.gallery#image",
                "image": {"$type": "blob", "ref": {"$link": cid}, "mimeType": "image/jpeg", "size": 1},
                "alt": alt,
                "aspectRatio": {"width": 4, "height": 3},
            })
        };
        serde_json::json!({
            "$type": "app.bsky.embed.gallery",
            "items": [
                image("bafkreigallery0", "first"),
                {"$type": "app.bsky.embed.gallery#futureItem"},
                image("bafkreigallery2", "third"),
            ],
        })
    }

    fn gallery_rows(uri: &str) -> Vec<(String, String, String, String)> {
        vec![
            (
                uri.to_owned(),
                "0".to_owned(),
                "bafkreigallery0".to_owned(),
                "first".to_owned(),
            ),
            (
                uri.to_owned(),
                "2".to_owned(),
                "bafkreigallery2".to_owned(),
                "third".to_owned(),
            ),
        ]
    }

    #[test]
    fn gallery_images_are_extracted_apart_from_image_embeds() {
        let uri = "at://did:plc:gallery/app.bsky.feed.post/1";
        let images_embed = serde_json::json!({
            "$type": "app.bsky.embed.images",
            "images": [{"image": {"ref": "bafkreiimage0"}, "alt": "plain"}, {"alt": "no blob"}],
        });
        let with_media = serde_json::json!({
            "$type": "app.bsky.embed.recordWithMedia",
            "record": {"record": {"uri": "at://did:plc:other/app.bsky.feed.post/q", "cid": "bafyq"}},
            "media": gallery_embed(),
        });
        let no_media = serde_json::json!({"$type": "app.bsky.embed.recordWithMedia"});
        let external = serde_json::json!({"$type": "app.bsky.embed.external"});

        for embed in [gallery_embed(), with_media] {
            let (mut images, mut gallery, mut videos) = (Vec::new(), Vec::new(), Vec::new());
            IndexerManager::extract_embed_data(&embed, uri, &mut images, &mut gallery, &mut videos);
            assert_eq!(gallery, gallery_rows(uri));
            assert!(images.is_empty());
            assert!(videos.is_empty());
        }

        let (mut images, mut gallery, mut videos) = (Vec::new(), Vec::new(), Vec::new());
        for embed in [images_embed, no_media, external] {
            IndexerManager::extract_embed_data(&embed, uri, &mut images, &mut gallery, &mut videos);
        }
        assert_eq!(
            images,
            vec![(
                uri.to_owned(),
                "0".to_owned(),
                "bafkreiimage0".to_owned(),
                "plain".to_owned()
            )]
        );
        assert!(gallery.is_empty());
        assert!(videos.is_empty());
    }

    #[tokio::test]
    async fn gallery_posts_index_their_images_on_the_live_and_bulk_paths() {
        use crate::types::IndexJob;

        let pool = setup_test_pool();
        let test_did = "did:plc:wintermute-test-gallery";
        let client = pool.get().await.unwrap();
        let clear_embeds = || async {
            for table in ["post_embed_gallery_image", "post_embed_image"] {
                client
                    .execute(
                        &format!("DELETE FROM {table} WHERE \"postUri\" LIKE $1"),
                        &[&format!("at://{test_did}/%")],
                    )
                    .await
                    .unwrap();
            }
        };
        cleanup_test_data(&pool, test_did).await;
        clear_embeds().await;

        let job = |rkey: &str| IndexJob {
            uri: format!("at://{test_did}/app.bsky.feed.post/{rkey}"),
            cid: "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "gallery post",
                "createdAt": "2026-10-04T14:00:00.000Z",
                "embed": gallery_embed(),
            })),
            indexed_at: "2026-10-04T14:00:00.000Z".to_owned(),
            rev: "3lgallery".to_owned(),
            provenance: None,
        };

        let live = job("live");
        IndexerManager::process_job(&pool, &live, false)
            .await
            .unwrap();
        let bulk = job("bulk");
        let (results, batch_failed) = IndexerManager::process_jobs_batch(
            &pool,
            &[(b"gallery".to_vec(), bulk.clone())],
            false,
            false,
        )
        .await;
        assert!(!batch_failed);
        assert!(results.iter().all(|(_, r)| r.is_ok()), "{results:?}");

        for uri in [&live.uri, &bulk.uri] {
            let rows = client
                .query(
                    "SELECT \"postUri\", position, \"imageCid\", alt \
                     FROM post_embed_gallery_image WHERE \"postUri\" = $1 ORDER BY position",
                    &[uri],
                )
                .await
                .unwrap();
            let rows: Vec<(String, String, String, String)> = rows
                .iter()
                .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
                .collect();
            assert_eq!(rows, gallery_rows(uri));
            let images: i64 = client
                .query_one(
                    "SELECT COUNT(*) FROM post_embed_image WHERE \"postUri\" = $1",
                    &[uri],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(images, 0);
        }

        clear_embeds().await;
        cleanup_test_data(&pool, test_did).await;
    }

    #[tokio::test]
    async fn bulk_post_langs_tags_round_trip_as_arrays() {
        use crate::indexer::bulk::{self, PostCopyRow};

        let pool = setup_test_pool();
        let test_did = "did:plc:wintermute-test-langs-arrays";
        cleanup_test_data(&pool, test_did).await;

        let client = pool.get().await.unwrap();
        client
            .execute(
                "INSERT INTO actor (did, \"indexedAt\") VALUES ($1, NOW()) \
                 ON CONFLICT (did) DO NOTHING",
                &[&test_did],
            )
            .await
            .unwrap();

        let uri = format!("at://{test_did}/app.bsky.feed.post/langstest1");
        let langs_json = vec![serde_json::json!("en"), serde_json::json!("pt-BR")];
        let tags_json = vec![serde_json::json!(r#"tag "quoted""#)];
        let row = PostCopyRow {
            uri: uri.clone(),
            cid: "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4".to_owned(),
            creator: test_did.to_owned(),
            text: "langs round trip".to_owned(),
            reply_root: None,
            reply_root_cid: None,
            reply_parent: None,
            reply_parent_cid: None,
            created_at: "2026-07-30T00:00:00.000Z".to_owned(),
            indexed_at: "2026-07-30T00:00:00.000Z".to_owned(),
            langs: Some(bulk::pg_text_array_literal(&langs_json)),
            tags: Some(bulk::pg_text_array_literal(&tags_json)),
        };
        bulk::copy_insert_posts(&client, &[row], true)
            .await
            .unwrap();

        let db_row = client
            .query_one(
                "SELECT langs::text[], tags::text[] FROM post WHERE uri = $1",
                &[&uri],
            )
            .await
            .unwrap();
        let langs: Vec<String> = db_row.get(0);
        let tags: Vec<String> = db_row.get(1);
        assert_eq!(langs, vec!["en".to_owned(), "pt-BR".to_owned()]);
        assert_eq!(tags, vec![r#"tag "quoted""#.to_owned()]);

        cleanup_test_data(&pool, test_did).await;
    }

    #[tokio::test]
    async fn bulk_like_repost_and_quote_copies_keep_empty_subject_fields() {
        use crate::indexer::bulk::{self, SubjectRecordRow};

        let pool = setup_test_pool();
        let creator = "did:plc:wintermute-test-empty-subject";
        let cid = "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4";
        let target = "at://did:plc:wintermute-test-empty-subject-target/app.bsky.feed.post/p1";
        let stamp = "2026-07-30T00:00:00.000Z";
        cleanup_test_data(&pool, creator).await;

        let client = pool.get().await.unwrap();
        let quote_prefix = format!("at://{creator}/%");
        client
            .execute("DELETE FROM quote WHERE uri LIKE $1", &[&quote_prefix])
            .await
            .unwrap();
        client
            .execute("DELETE FROM post_agg WHERE uri IN ($1, '')", &[&target])
            .await
            .unwrap();

        let row =
            |collection: &str, rkey: &str, subject: &str, subject_cid: &str| SubjectRecordRow {
                uri: format!("at://{creator}/{collection}/{rkey}"),
                cid: cid.to_owned(),
                creator: creator.to_owned(),
                subject: subject.to_owned(),
                subject_cid: subject_cid.to_owned(),
                created_at: stamp.to_owned(),
                indexed_at: stamp.to_owned(),
                via: None,
                via_cid: Some(String::new()),
            };

        let likes = [
            row("app.bsky.feed.like", "empty", "", ""),
            row("app.bsky.feed.like", "full", target, cid),
        ];
        bulk::copy_insert_likes(&client, &likes, true)
            .await
            .unwrap();
        let reposts = [
            row("app.bsky.feed.repost", "empty", "", ""),
            row("app.bsky.feed.repost", "nocid", target, ""),
        ];
        bulk::copy_insert_reposts(&client, &reposts, true)
            .await
            .unwrap();
        let quote_uri = format!("at://{creator}/app.bsky.feed.post/quoting");
        bulk::copy_insert_quotes(
            &client,
            &[(
                quote_uri.clone(),
                cid.to_owned(),
                target.to_owned(),
                String::new(),
                stamp.to_owned(),
                stamp.to_owned(),
            )],
            false,
        )
        .await
        .unwrap();

        for (table, expected) in [
            ("like", vec![("", ""), (target, cid)]),
            ("repost", vec![("", ""), (target, "")]),
        ] {
            let query = format!(
                "SELECT subject, \"subjectCid\", via, \"viaCid\" FROM \"{table}\" \
                 WHERE creator = $1 ORDER BY subject"
            );
            let rows = client.query(&query, &[&creator]).await.unwrap();
            assert_eq!(rows.len(), 2, "{table} must hold exactly both rows");
            for (found, (subject, subject_cid)) in rows.iter().zip(expected) {
                assert_eq!(found.get::<_, String>(0), subject);
                assert_eq!(found.get::<_, String>(1), subject_cid);
                assert_eq!(found.get::<_, Option<String>>(2), None);
                assert_eq!(found.get::<_, Option<String>>(3), None);
            }
        }
        let counted = client
            .query_one(
                "SELECT \"likeCount\", \"repostCount\" FROM post_agg WHERE uri = $1",
                &[&target],
            )
            .await
            .unwrap();
        assert_eq!(counted.get::<_, i64>(0), 1);
        assert_eq!(counted.get::<_, i64>(1), 1);
        let uncounted = client
            .query_one("SELECT count(*) FROM post_agg WHERE uri = ''", &[])
            .await
            .unwrap();
        assert_eq!(uncounted.get::<_, i64>(0), 0);
        let quote = client
            .query_one(
                "SELECT subject, \"subjectCid\" FROM quote WHERE uri = $1",
                &[&quote_uri],
            )
            .await
            .unwrap();
        assert_eq!(quote.get::<_, String>(0), target);
        assert_eq!(quote.get::<_, String>(1), "");

        client
            .execute("DELETE FROM quote WHERE uri LIKE $1", &[&quote_prefix])
            .await
            .unwrap();
        client
            .execute("DELETE FROM post_agg WHERE uri = $1", &[&target])
            .await
            .unwrap();
        cleanup_test_data(&pool, creator).await;
    }

    #[tokio::test]
    async fn bulk_aggregates_increment_exactly_and_are_replay_safe() {
        use crate::indexer::bulk::{self, PostCopyRow};

        let pool = setup_test_pool();
        let creator = "did:plc:wintermute-test-agg-creator";
        let subject = "did:plc:wintermute-test-agg-subject";
        for did in [creator, subject] {
            cleanup_test_data(&pool, did).await;
        }

        let client = pool.get().await.unwrap();
        for did in [creator, subject] {
            client
                .execute(
                    "INSERT INTO actor (did, \"indexedAt\") VALUES ($1, NOW()) \
                     ON CONFLICT (did) DO NOTHING",
                    &[&did],
                )
                .await
                .unwrap();
        }

        let post = |rkey: &str| PostCopyRow {
            uri: format!("at://{creator}/app.bsky.feed.post/{rkey}"),
            cid: "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4".to_owned(),
            creator: creator.to_owned(),
            text: format!("agg test {rkey}"),
            reply_root: None,
            reply_root_cid: None,
            reply_parent: None,
            reply_parent_cid: None,
            created_at: "2026-07-30T00:00:00.000Z".to_owned(),
            indexed_at: "2026-07-30T00:00:00.000Z".to_owned(),
            langs: None,
            tags: None,
        };
        let posts = vec![post("aggpost1"), post("aggpost2")];
        bulk::copy_insert_posts(&client, &posts, true)
            .await
            .unwrap();
        // Replay the identical batch: dupes insert nothing and add nothing.
        bulk::copy_insert_posts(&client, &posts, true)
            .await
            .unwrap();

        let follow = crate::types::IndexJob {
            uri: format!("at://{creator}/app.bsky.graph.follow/aggfollow1"),
            cid: "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({
                "subject": subject,
                "createdAt": "2026-07-30T00:00:00.000Z",
            })),
            indexed_at: "2026-07-30T00:00:00.000Z".to_owned(),
            rev: "3a".to_owned(),
            provenance: None,
        };
        let batch = [(b"follow".to_vec(), follow)];
        for _ in 0..2 {
            let (results, _) =
                IndexerManager::process_jobs_batch(&pool, &batch, false, false).await;
            results[0].1.as_ref().unwrap();
        }

        let row = client
            .query_one(
                "SELECT \"postsCount\", \"followsCount\" FROM profile_agg WHERE did = $1",
                &[&creator],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 2, "postsCount must be exactly 2");
        assert_eq!(row.get::<_, i64>(1), 1, "followsCount must be exactly 1");

        let row = client
            .query_one(
                "SELECT \"followersCount\" FROM profile_agg WHERE did = $1",
                &[&subject],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 1, "followersCount must be exactly 1");

        for did in [creator, subject] {
            cleanup_test_data(&pool, did).await;
        }
    }

    #[test]
    fn collect_subject_notifications_recipients_and_self_skips() {
        let record = serde_json::json!({
            "subject": {"uri": "at://did:plc:subject-author/app.bsky.feed.post/abc"},
            "via": {"uri": "at://did:plc:reposter/app.bsky.feed.repost/xyz"},
        });
        let mut rows = Vec::new();
        IndexerManager::collect_subject_notifications(
            &mut rows,
            &record,
            "did:plc:liker",
            "at://did:plc:liker/app.bsky.feed.like/1",
            "cid1",
            "at://did:plc:subject-author/app.bsky.feed.post/abc",
            "2026-07-30T00:00:00.000Z",
            "like",
            "like-via-repost",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].did, "did:plc:subject-author");
        assert_eq!(rows[0].reason, "like");
        assert_eq!(
            rows[0].reason_subject.as_deref(),
            Some("at://did:plc:subject-author/app.bsky.feed.post/abc")
        );
        assert_eq!(rows[1].did, "did:plc:reposter");
        assert_eq!(rows[1].reason, "like-via-repost");

        // Self-like and self-via generate nothing
        let mut rows = Vec::new();
        IndexerManager::collect_subject_notifications(
            &mut rows,
            &serde_json::json!({
                "subject": {"uri": "at://did:plc:liker/app.bsky.feed.post/own"},
                "via": {"uri": "at://did:plc:liker/app.bsky.feed.repost/own"},
            }),
            "did:plc:liker",
            "at://did:plc:liker/app.bsky.feed.like/2",
            "cid2",
            "at://did:plc:liker/app.bsky.feed.post/own",
            "2026-07-30T00:00:00.000Z",
            "like",
            "like-via-repost",
        );
        assert!(rows.is_empty());

        // Liking through the author's own repost notifies the author once
        let mut rows = Vec::new();
        IndexerManager::collect_subject_notifications(
            &mut rows,
            &serde_json::json!({
                "subject": {"uri": "at://did:plc:subject-author/app.bsky.feed.post/abc"},
                "via": {"uri": "at://did:plc:subject-author/app.bsky.feed.repost/xyz"},
            }),
            "did:plc:liker",
            "at://did:plc:liker/app.bsky.feed.like/4",
            "cid4",
            "at://did:plc:subject-author/app.bsky.feed.post/abc",
            "2026-07-30T00:00:00.000Z",
            "like",
            "like-via-repost",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].did, "did:plc:subject-author");
        assert_eq!(rows[0].reason, "like");

        // Empty subject generates nothing
        let mut rows = Vec::new();
        IndexerManager::collect_subject_notifications(
            &mut rows,
            &serde_json::json!({}),
            "did:plc:liker",
            "at://did:plc:liker/app.bsky.feed.like/3",
            "cid3",
            "",
            "2026-07-30T00:00:00.000Z",
            "like",
            "like-via-repost",
        );
        assert!(rows.is_empty());
    }

    #[tokio::test]
    async fn bulk_notifications_and_post_agg_are_exact_and_replay_safe() {
        use crate::indexer::bulk::{self, NotificationRow, PostCopyRow};

        let pool = setup_test_pool();
        let author = "did:plc:wintermute-test-notif-author";
        let recipient = "did:plc:wintermute-test-notif-recip";
        for did in [author, recipient] {
            cleanup_test_data(&pool, did).await;
        }

        let client = pool.get().await.unwrap();
        for did in [author, recipient] {
            client
                .execute(
                    "INSERT INTO actor (did, \"indexedAt\") VALUES ($1, NOW()) \
                     ON CONFLICT (did) DO NOTHING",
                    &[&did],
                )
                .await
                .unwrap();
        }

        let parent_uri = format!("at://{recipient}/app.bsky.feed.post/notifparent");
        let cid = "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4".to_owned();
        let ts = "2026-07-30T00:00:00.000Z".to_owned();
        client
            .execute("DELETE FROM post_agg WHERE uri = $1", &[&parent_uri])
            .await
            .unwrap();
        client
            .execute("DELETE FROM quote WHERE subject = $1", &[&parent_uri])
            .await
            .unwrap();

        // Parent post by recipient, then a batch reply by author: replyCount
        // increments exactly once across a replay.
        let parent = PostCopyRow {
            uri: parent_uri.clone(),
            cid: cid.clone(),
            creator: recipient.to_owned(),
            text: "parent".to_owned(),
            reply_root: None,
            reply_root_cid: None,
            reply_parent: None,
            reply_parent_cid: None,
            created_at: ts.clone(),
            indexed_at: ts.clone(),
            langs: None,
            tags: None,
        };
        let reply = PostCopyRow {
            uri: format!("at://{author}/app.bsky.feed.post/notifreply"),
            cid: cid.clone(),
            creator: author.to_owned(),
            text: "reply".to_owned(),
            reply_root: Some(parent_uri.clone()),
            reply_root_cid: Some(cid.clone()),
            reply_parent: Some(parent_uri.clone()),
            reply_parent_cid: Some(cid.clone()),
            created_at: ts.clone(),
            indexed_at: ts.clone(),
            langs: None,
            tags: None,
        };
        let applied = bulk::copy_insert_posts(&client, &[parent, reply], true)
            .await
            .unwrap();
        assert_eq!(applied.len(), 2, "both posts must apply");
        let replay_row = PostCopyRow {
            uri: format!("at://{author}/app.bsky.feed.post/notifreply"),
            cid: cid.clone(),
            creator: author.to_owned(),
            text: "reply replay".to_owned(),
            reply_root: Some(parent_uri.clone()),
            reply_root_cid: Some(cid.clone()),
            reply_parent: Some(parent_uri.clone()),
            reply_parent_cid: Some(cid.clone()),
            created_at: ts.clone(),
            indexed_at: ts.clone(),
            langs: None,
            tags: None,
        };
        let replayed = bulk::copy_insert_posts(&client, &[replay_row], true)
            .await
            .unwrap();
        assert!(replayed.is_empty(), "replayed post must not re-apply");

        // Batch likes and reposts of the parent: likeCount/repostCount exact
        // across replays.
        let like = bulk::SubjectRecordRow {
            uri: format!("at://{author}/app.bsky.feed.like/notiflike"),
            cid: cid.clone(),
            creator: author.to_owned(),
            subject: parent_uri.clone(),
            subject_cid: cid.clone(),
            created_at: ts.clone(),
            indexed_at: ts.clone(),
            via: None,
            via_cid: None,
        };
        let like_applied = bulk::copy_insert_likes(&client, std::slice::from_ref(&like), true)
            .await
            .unwrap();
        assert_eq!(like_applied.len(), 1);
        let like_replayed = bulk::copy_insert_likes(&client, std::slice::from_ref(&like), true)
            .await
            .unwrap();
        assert!(like_replayed.is_empty());

        let repost = bulk::SubjectRecordRow {
            uri: format!("at://{author}/app.bsky.feed.repost/notifrepost"),
            cid: cid.clone(),
            creator: author.to_owned(),
            subject: parent_uri.clone(),
            subject_cid: cid.clone(),
            created_at: ts.clone(),
            indexed_at: ts.clone(),
            via: None,
            via_cid: None,
        };
        bulk::copy_insert_reposts(&client, std::slice::from_ref(&repost), true)
            .await
            .unwrap();
        bulk::copy_insert_reposts(&client, std::slice::from_ref(&repost), true)
            .await
            .unwrap();

        // Batch quote of the parent: quoteCount exact across replays.
        let quote = (
            format!("at://{author}/app.bsky.feed.post/notifquote"),
            cid.clone(),
            parent_uri.clone(),
            cid.clone(),
            ts.clone(),
            ts.clone(),
        );
        bulk::copy_insert_quotes(&client, std::slice::from_ref(&quote), true)
            .await
            .unwrap();
        bulk::copy_insert_quotes(&client, std::slice::from_ref(&quote), true)
            .await
            .unwrap();

        let agg = client
            .query_one(
                "SELECT \"replyCount\", \"likeCount\", \"repostCount\", \"quoteCount\" \
                 FROM post_agg WHERE uri = $1",
                &[&parent_uri],
            )
            .await
            .unwrap();
        assert_eq!(agg.get::<_, i64>(0), 1, "replyCount must be exactly 1");
        assert_eq!(agg.get::<_, i64>(1), 1, "likeCount must be exactly 1");
        assert_eq!(agg.get::<_, i64>(2), 1, "repostCount must be exactly 1");
        assert_eq!(agg.get::<_, i64>(3), 1, "quoteCount must be exactly 1");

        // Bulk notifications dedupe on (did, recordUri, reason).
        let notif = NotificationRow {
            did: recipient.to_owned(),
            author: author.to_owned(),
            record_uri: format!("at://{author}/app.bsky.feed.like/notiflike"),
            record_cid: cid.clone(),
            reason: "like",
            reason_subject: Some(parent_uri.clone()),
            sort_at: ts.clone(),
        };
        bulk::copy_insert_notifications(&client, std::slice::from_ref(&notif))
            .await
            .unwrap();
        bulk::copy_insert_notifications(&client, std::slice::from_ref(&notif))
            .await
            .unwrap();
        let notif_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM notification WHERE did = $1 AND author = $2",
                &[&recipient, &author],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(notif_count, 1, "notification must dedupe to exactly 1");

        client
            .execute("DELETE FROM post_agg WHERE uri = $1", &[&parent_uri])
            .await
            .unwrap();
        for did in [author, recipient] {
            cleanup_test_data(&pool, did).await;
        }
    }

    #[tokio::test]
    async fn a_bulk_batch_without_the_like_constraint_keeps_one_row_per_subject() {
        use crate::types::IndexJob;

        // A `like` table with no `(subject, creator)` constraint, ahead of the
        // real one on this pool's search path only.
        let pool = setup_test_pool();
        pool.get()
            .await
            .unwrap()
            .batch_execute(
                "CREATE SCHEMA IF NOT EXISTS likes_without_unique;
                 CREATE TABLE IF NOT EXISTS likes_without_unique.\"like\"
                   (LIKE public.\"like\" INCLUDING DEFAULTS INCLUDING GENERATED);
                 CREATE UNIQUE INDEX IF NOT EXISTS like_uri_idx
                   ON likes_without_unique.\"like\" (uri);",
            )
            .await
            .unwrap();
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let separator = if database_url.contains('?') { '&' } else { '?' };
        let unconstrained = crate::config::create_pg_pool(
            &format!(
                "{database_url}{separator}options=-csearch_path%3Dlikes_without_unique,public"
            ),
            crate::config::pg_pool_config(16),
        )
        .expect("test pool builds");

        let liker = "did:plc:wintermute-test-repeated-liker";
        cleanup_test_data(&pool, liker).await;
        let client = pool.get().await.unwrap();
        client
            .execute(
                "DELETE FROM likes_without_unique.\"like\" WHERE creator = $1",
                &[&liker],
            )
            .await
            .unwrap();
        let post = "at://did:plc:wintermute-test-repeated-author/app.bsky.feed.post/p1";
        let cid = "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4";
        let ts = "2026-11-18T00:00:00.000Z";
        let like = |rkey: &str, subject: &str| {
            let uri = format!("at://{liker}/app.bsky.feed.like/{rkey}");
            let job = IndexJob {
                uri: uri.clone(),
                cid: cid.to_owned(),
                action: WriteAction::Create,
                record: Some(serde_json::json!({
                    "$type": "app.bsky.feed.like",
                    "subject": {"uri": subject, "cid": cid},
                    "createdAt": ts,
                })),
                indexed_at: ts.to_owned(),
                rev: "3repeated".to_owned(),
                provenance: None,
            };
            (uri.into_bytes(), job)
        };
        let jobs = vec![
            like("first", post),
            like("second", post),
            like("empty1", ""),
            like("empty2", ""),
        ];

        let (results, batch_failed) =
            IndexerManager::process_jobs_batch(&unconstrained, &jobs, true, false).await;

        assert!(!batch_failed, "{results:?}");
        assert!(results.iter().all(|(_, r)| r.is_ok()), "{results:?}");
        let rows: Vec<(String, String)> = client
            .query(
                "SELECT uri, subject FROM likes_without_unique.\"like\" \
                 WHERE creator = $1 ORDER BY uri",
                &[&liker],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        assert_eq!(
            rows,
            vec![
                (
                    format!("at://{liker}/app.bsky.feed.like/empty1"),
                    String::new()
                ),
                (
                    format!("at://{liker}/app.bsky.feed.like/first"),
                    post.to_owned()
                ),
            ]
        );
        let records: i64 = client
            .query_one("SELECT count(*) FROM record WHERE did = $1", &[&liker])
            .await
            .unwrap()
            .get(0);
        assert_eq!(records, 4);

        client
            .execute(
                "DELETE FROM likes_without_unique.\"like\" WHERE creator = $1",
                &[&liker],
            )
            .await
            .unwrap();
        cleanup_test_data(&pool, liker).await;
    }

    #[tokio::test]
    async fn batch_toggle_sequence_keeps_final_like_and_exact_counts() {
        use crate::indexer::bulk::PostCopyRow;
        use crate::types::{IndexJob, WriteAction};

        let pool = setup_test_pool();
        let liker = "did:plc:wintermute-test-toggle-liker";
        let author = "did:plc:wintermute-test-toggle-author";
        for did in [liker, author] {
            cleanup_test_data(&pool, did).await;
        }

        let client = pool.get().await.unwrap();
        for did in [liker, author] {
            client
                .execute(
                    "INSERT INTO actor (did, \"indexedAt\") VALUES ($1, NOW()) \
                     ON CONFLICT (did) DO NOTHING",
                    &[&did],
                )
                .await
                .unwrap();
        }

        let post_uri = format!("at://{author}/app.bsky.feed.post/togglepost");
        let cid = "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4".to_owned();
        let ts = "2026-07-31T00:00:00.000Z".to_owned();
        client
            .execute("DELETE FROM post_agg WHERE uri = $1", &[&post_uri])
            .await
            .unwrap();
        crate::indexer::bulk::copy_insert_posts(
            &client,
            &[PostCopyRow {
                uri: post_uri.clone(),
                cid: cid.clone(),
                creator: author.to_owned(),
                text: "toggle target".to_owned(),
                reply_root: None,
                reply_root_cid: None,
                reply_parent: None,
                reply_parent_cid: None,
                created_at: ts.clone(),
                indexed_at: ts.clone(),
                langs: None,
                tags: None,
            }],
            true,
        )
        .await
        .unwrap();

        let like_record = serde_json::json!({
            "$type": "app.bsky.feed.like",
            "subject": {"uri": post_uri, "cid": cid},
            "createdAt": ts,
        });
        let like_uri = |rkey: &str| format!("at://{liker}/app.bsky.feed.like/{rkey}");
        let job = |rkey: &str, action: WriteAction, rev: &str, with_record: bool| IndexJob {
            uri: like_uri(rkey),
            cid: cid.clone(),
            action,
            record: with_record.then(|| like_record.clone()),
            indexed_at: ts.clone(),
            rev: rev.to_owned(),
            provenance: None,
        };

        // like, unlike, re-like within ONE drain batch: the phase split
        // (creates before deletes) must not eat the final like.
        let jobs = vec![
            (
                b"k1".to_vec(),
                job("toggle1", WriteAction::Create, "3a", true),
            ),
            (
                b"k2".to_vec(),
                job("toggle1", WriteAction::Delete, "3b", false),
            ),
            (
                b"k3".to_vec(),
                job("toggle2", WriteAction::Create, "3c", true),
            ),
        ];
        let (results, batch_failed) =
            IndexerManager::process_jobs_batch(&pool, &jobs, false, false).await;
        assert!(!batch_failed);
        assert_eq!(results.len(), 3);
        for (_, r) in &results {
            assert!(r.is_ok(), "job failed: {r:?}");
        }

        let final_like: Option<String> = client
            .query_opt(
                "SELECT uri FROM \"like\" WHERE creator = $1 AND subject = $2",
                &[&liker, &post_uri],
            )
            .await
            .unwrap()
            .map(|r| r.get(0));
        assert_eq!(
            final_like.as_deref(),
            Some(like_uri("toggle2").as_str()),
            "the re-like must survive the toggle sequence"
        );
        let agg: i64 = client
            .query_one(
                "SELECT \"likeCount\" FROM post_agg WHERE uri = $1",
                &[&post_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(agg, 1, "likeCount must be exactly 1 after toggle");

        // Cross-batch toggle: unlike toggle2 and re-like as toggle3 in ONE
        // batch (the create of toggle2 was a prior batch). Deletes must run
        // before creates or toggle3 dies on the (subject, creator) conflict
        // with toggle2's still-present row.
        let cross_jobs = vec![
            (
                b"k4".to_vec(),
                job("toggle2", WriteAction::Delete, "3d", false),
            ),
            (
                b"k5".to_vec(),
                job("toggle3", WriteAction::Create, "3e", true),
            ),
        ];
        let (results, batch_failed) =
            IndexerManager::process_jobs_batch(&pool, &cross_jobs, false, false).await;
        assert!(!batch_failed);
        assert!(results.iter().all(|(_, r)| r.is_ok()));

        let final_like: Option<String> = client
            .query_opt(
                "SELECT uri FROM \"like\" WHERE creator = $1 AND subject = $2",
                &[&liker, &post_uri],
            )
            .await
            .unwrap()
            .map(|r| r.get(0));
        assert_eq!(
            final_like.as_deref(),
            Some(like_uri("toggle3").as_str()),
            "the cross-batch re-like must survive the phase split"
        );
        let agg: i64 = client
            .query_one(
                "SELECT \"likeCount\" FROM post_agg WHERE uri = $1",
                &[&post_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            agg, 1,
            "likeCount must be exactly 1 after cross-batch toggle"
        );

        // Final unlike in its own batch: the batch delete path must decrement.
        let delete_jobs = vec![(
            b"k6".to_vec(),
            job("toggle3", WriteAction::Delete, "3f", false),
        )];
        let (results, batch_failed) =
            IndexerManager::process_jobs_batch(&pool, &delete_jobs, false, false).await;
        assert!(!batch_failed);
        assert!(results.iter().all(|(_, r)| r.is_ok()));

        let remaining: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM \"like\" WHERE creator = $1 AND subject = $2",
                &[&liker, &post_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(remaining, 0, "unlike must delete the like row");
        let agg: i64 = client
            .query_one(
                "SELECT \"likeCount\" FROM post_agg WHERE uri = $1",
                &[&post_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(agg, 0, "likeCount must return to exactly 0 after unlike");

        // A batch reply must notify the parent author via the set-based walk.
        let reply_uri = format!("at://{liker}/app.bsky.feed.post/togglereply");
        let reply_record = serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "reply via batch",
            "reply": {
                "root": {"uri": post_uri, "cid": cid},
                "parent": {"uri": post_uri, "cid": cid},
            },
            "createdAt": ts,
        });
        let reply_jobs = vec![(
            b"k7".to_vec(),
            IndexJob {
                uri: reply_uri.clone(),
                cid: cid.clone(),
                action: WriteAction::Create,
                record: Some(reply_record),
                indexed_at: ts.clone(),
                rev: "3g".to_owned(),
                provenance: None,
            },
        )];
        let (results, batch_failed) =
            IndexerManager::process_jobs_batch(&pool, &reply_jobs, false, false).await;
        assert!(!batch_failed);
        assert!(results.iter().all(|(_, r)| r.is_ok()));

        let reply_notif: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM notification \
                 WHERE did = $1 AND \"recordUri\" = $2 AND reason = 'reply'",
                &[&author, &reply_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            reply_notif, 1,
            "parent author must get a reply notification"
        );

        client
            .execute("DELETE FROM post_agg WHERE uri = $1", &[&post_uri])
            .await
            .unwrap();
        for did in [liker, author] {
            cleanup_test_data(&pool, did).await;
        }
    }

    #[test]
    fn admitted_by_key_keeps_the_first_job_under_each_key() {
        use crate::types::{IndexJob, WriteAction};

        let job = |rkey: &str| IndexJob {
            uri: format!("at://did:plc:lookupdid/app.bsky.feed.post/{rkey}"),
            cid: "cid".to_owned(),
            action: WriteAction::Create,
            record: None,
            indexed_at: "2026-08-01T00:00:00.000Z".to_owned(),
            rev: "3a".to_owned(),
            provenance: None,
        };
        let admitted: Vec<(Vec<u8>, IndexJob)> = vec![
            (b"k1".to_vec(), job("first")),
            (b"k2".to_vec(), job("second")),
            (b"k1".to_vec(), job("repeat")),
        ];

        let by_key = IndexerManager::admitted_by_key(&admitted);

        assert_eq!(by_key.len(), 2);
        assert_eq!(
            by_key[b"k1".as_slice()].uri,
            "at://did:plc:lookupdid/app.bsky.feed.post/first"
        );
        assert_eq!(
            by_key[b"k2".as_slice()].uri,
            "at://did:plc:lookupdid/app.bsky.feed.post/second"
        );
        assert!(!by_key.contains_key(b"k3".as_slice()));
        assert!(IndexerManager::admitted_by_key(&[]).is_empty());
    }

    #[test]
    fn shard_live_jobs_is_deterministic_and_did_sticky() {
        use crate::types::{IndexJob, WriteAction};

        let job = |did: &str, rkey: &str| IndexJob {
            uri: format!("at://{did}/app.bsky.feed.post/{rkey}"),
            cid: "cid".to_owned(),
            action: WriteAction::Create,
            record: None,
            indexed_at: "2026-08-01T00:00:00.000Z".to_owned(),
            rev: "3a".to_owned(),
            provenance: None,
        };
        let batch: Vec<(Vec<u8>, IndexJob)> = (0u8..40)
            .map(|i| {
                let did = format!("did:plc:sharddid{}", i % 7);
                (vec![i], job(&did, &format!("r{i}")))
            })
            .collect();

        let single = IndexerManager::shard_live_jobs(batch.clone(), 1);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].len(), 40);

        let shards = IndexerManager::shard_live_jobs(batch.clone(), 4);
        assert_eq!(shards.len(), 4);
        assert_eq!(shards.iter().map(Vec::len).sum::<usize>(), 40);

        let mut did_to_shard = std::collections::HashMap::new();
        for (idx, shard) in shards.iter().enumerate() {
            for (_, j) in shard {
                let did = j.uri.split('/').nth(2).unwrap().to_owned();
                if let Some(prev) = did_to_shard.insert(did, idx) {
                    assert_eq!(prev, idx, "did split across shards");
                }
            }
        }
        assert!(
            did_to_shard
                .values()
                .collect::<std::collections::HashSet<_>>()
                .len()
                > 1,
            "test dids all hashed to one shard"
        );

        let again = IndexerManager::shard_live_jobs(batch, 4);
        for (a, b) in shards.iter().zip(again.iter()) {
            assert!(
                a.iter().map(|(k, _)| k).eq(b.iter().map(|(k, _)| k)),
                "shard assignment not deterministic"
            );
        }
    }

    #[tokio::test]
    async fn live_enqueue_wakes_waiting_drain() {
        use crate::types::{IndexJob, WriteAction};

        let (storage, _dir) = setup_test_storage();
        let storage = Arc::new(storage);
        let job = IndexJob {
            uri: "at://did:plc:wintermute-test-wakeup/app.bsky.feed.post/r1".to_owned(),
            cid: "cid".to_owned(),
            action: WriteAction::Create,
            record: None,
            indexed_at: "2026-08-01T00:00:00.000Z".to_owned(),
            rev: "3a".to_owned(),
            provenance: None,
        };

        // An enqueue from a plain thread stores a permit even with no waiter,
        // so the subsequent wait completes without consuming the timeout.
        let enqueuer = {
            let storage = Arc::clone(&storage);
            let job = job.clone();
            std::thread::spawn(move || storage.enqueue_firehose_live(&job).unwrap())
        };
        enqueuer.join().unwrap();

        let start = std::time::Instant::now();
        storage
            .wait_for_live_enqueue(std::time::Duration::from_secs(5))
            .await;
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "stored notify permit did not wake the waiter"
        );

        let start = std::time::Instant::now();
        storage
            .wait_for_live_enqueue(std::time::Duration::from_millis(20))
            .await;
        assert!(start.elapsed() >= std::time::Duration::from_millis(20));
    }

    async fn shard_pass_snapshot(
        pool: &Pool,
        post_uris: &[String],
        authors: &[String],
    ) -> (Vec<i64>, Vec<i64>, Vec<i64>) {
        let client = pool.get().await.unwrap();
        let mut like_rows = Vec::new();
        let mut like_counts = Vec::new();
        for uri in post_uris {
            let rows: i64 = client
                .query_one("SELECT COUNT(*) FROM \"like\" WHERE subject = $1", &[&uri])
                .await
                .unwrap()
                .get(0);
            like_rows.push(rows);
            let agg: i64 = client
                .query_one(
                    "SELECT COALESCE((SELECT \"likeCount\" FROM post_agg WHERE uri = $1), 0)",
                    &[&uri],
                )
                .await
                .unwrap()
                .get(0);
            like_counts.push(agg);
        }
        let mut notif_counts = Vec::new();
        for did in authors {
            let n: i64 = client
                .query_one(
                    "SELECT COUNT(*) FROM notification WHERE did = $1 AND reason = 'like'",
                    &[&did],
                )
                .await
                .unwrap()
                .get(0);
            notif_counts.push(n);
        }
        (like_rows, like_counts, notif_counts)
    }

    async fn run_shard_pass(
        pool: &Pool,
        jobs: &[(Vec<u8>, crate::types::IndexJob)],
        shards: usize,
    ) {
        let shard_batches = IndexerManager::shard_live_jobs(jobs.to_vec(), shards);
        let results = IndexerManager::process_live_shards(pool, &shard_batches, false).await;
        assert_eq!(results.len(), jobs.len());
        for (_, r) in &results {
            assert!(r.is_ok(), "job failed: {r:?}");
        }
    }

    #[tokio::test]
    async fn sharded_live_drain_matches_single_shard_results() {
        use crate::types::{IndexJob, WriteAction};

        let pool = setup_test_pool();
        let authors: Vec<String> = (0..3)
            .map(|i| format!("did:plc:wintermute-test-shard-author{i}"))
            .collect();
        let likers: Vec<String> = (0..3)
            .map(|i| format!("did:plc:wintermute-test-shard-liker{i}"))
            .collect();
        let all_dids: Vec<&str> = authors
            .iter()
            .chain(likers.iter())
            .map(String::as_str)
            .collect();

        let cid = "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4".to_owned();
        let ts = "2026-08-01T00:00:00.000Z".to_owned();
        let post_uris: Vec<String> = authors
            .iter()
            .enumerate()
            .map(|(i, a)| format!("at://{a}/app.bsky.feed.post/shardpost{i}"))
            .collect();
        let toggle_uri = format!("at://{}/app.bsky.feed.like/shardtoggle", likers[0]);

        let mut jobs: Vec<(Vec<u8>, IndexJob)> = Vec::new();
        let mut key = 0u8;
        let mut push = |jobs: &mut Vec<(Vec<u8>, IndexJob)>,
                        uri: String,
                        action: WriteAction,
                        record: Option<serde_json::Value>,
                        rev: &str| {
            key += 1;
            jobs.push((
                vec![key],
                IndexJob {
                    uri,
                    cid: cid.clone(),
                    action,
                    record,
                    indexed_at: ts.clone(),
                    rev: rev.to_owned(),
                    provenance: None,
                },
            ));
        };
        for (i, uri) in post_uris.iter().enumerate() {
            let record = serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": format!("shard post {i}"),
                "createdAt": ts,
            });
            push(
                &mut jobs,
                uri.clone(),
                WriteAction::Create,
                Some(record),
                "3a",
            );
        }
        for (i, post_uri) in post_uris.iter().enumerate() {
            for (j, liker) in likers.iter().enumerate() {
                let record = serde_json::json!({
                    "$type": "app.bsky.feed.like",
                    "subject": {"uri": post_uri, "cid": cid},
                    "createdAt": ts,
                });
                push(
                    &mut jobs,
                    format!("at://{liker}/app.bsky.feed.like/sl{i}{j}"),
                    WriteAction::Create,
                    Some(record),
                    "3a",
                );
            }
        }
        let second_toggle_uri = format!("at://{}/app.bsky.feed.like/shardtoggle2", likers[1]);
        for (uri, subject) in [
            (&toggle_uri, &post_uris[0]),
            (&second_toggle_uri, &post_uris[1]),
        ] {
            let record = serde_json::json!({
                "$type": "app.bsky.feed.like",
                "subject": {"uri": subject, "cid": cid},
                "createdAt": ts,
            });
            push(
                &mut jobs,
                uri.clone(),
                WriteAction::Create,
                Some(record),
                "3a",
            );
            push(&mut jobs, uri.clone(), WriteAction::Delete, None, "3b");
        }

        let mut snapshots = Vec::new();
        for shards in [1usize, 3] {
            for did in &all_dids {
                cleanup_test_data(&pool, did).await;
            }
            let client = pool.get().await.unwrap();
            for did in &all_dids {
                client
                    .execute(
                        "INSERT INTO actor (did, \"indexedAt\") VALUES ($1, NOW()) \
                         ON CONFLICT (did) DO NOTHING",
                        &[&did],
                    )
                    .await
                    .unwrap();
            }
            drop(client);

            run_shard_pass(&pool, &jobs, shards).await;

            let snap = shard_pass_snapshot(&pool, &post_uris, &authors).await;
            // Exact counts: 3 likes per post; the toggled like must be gone.
            assert_eq!(snap.0, vec![3, 3, 3], "like rows wrong at shards={shards}");
            assert_eq!(snap.1, vec![3, 3, 3], "likeCount wrong at shards={shards}");
            let client = pool.get().await.unwrap();
            for uri in [&toggle_uri, &second_toggle_uri] {
                let toggle_left: i64 = client
                    .query_one("SELECT COUNT(*) FROM \"like\" WHERE uri = $1", &[uri])
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(toggle_left, 0, "toggled like survived at shards={shards}");
            }
            snapshots.push(snap);
        }
        assert_eq!(
            snapshots[0], snapshots[1],
            "sharded results diverge from single-shard results"
        );

        for did in &all_dids {
            cleanup_test_data(&pool, did).await;
        }
    }

    #[tokio::test]
    async fn via_attribution_persists_from_batch_path() {
        use crate::types::{IndexJob, WriteAction};

        let pool = setup_test_pool();
        let author = "did:plc:wintermute-test-via-author";
        let actor = "did:plc:wintermute-test-via-actor";
        for did in [author, actor] {
            cleanup_test_data(&pool, did).await;
        }
        let client = pool.get().await.unwrap();
        for did in [author, actor] {
            client
                .execute(
                    "INSERT INTO actor (did, \"indexedAt\") VALUES ($1, NOW()) \
                     ON CONFLICT (did) DO NOTHING",
                    &[&did],
                )
                .await
                .unwrap();
        }
        drop(client);

        let cid = "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4";
        let ts = "2026-08-03T00:00:00.000Z";
        let post_uri = format!("at://{author}/app.bsky.feed.post/viapost");
        let via_uri = format!("at://{author}/app.bsky.feed.repost/viasource");
        let subject = serde_json::json!({"uri": post_uri, "cid": cid});
        let via = serde_json::json!({"uri": via_uri, "cid": cid});

        let job = |coll: &str, rkey: &str, record: serde_json::Value| IndexJob {
            uri: format!("at://{actor}/{coll}/{rkey}"),
            cid: cid.to_owned(),
            action: WriteAction::Create,
            record: Some(record),
            indexed_at: ts.to_owned(),
            rev: "3a".to_owned(),
            provenance: None,
        };
        let jobs = vec![
            (
                b"v1".to_vec(),
                job(
                    "app.bsky.feed.like",
                    "withvia",
                    serde_json::json!({"$type": "app.bsky.feed.like", "subject": subject, "via": via, "createdAt": ts}),
                ),
            ),
            (
                b"v2".to_vec(),
                job(
                    "app.bsky.feed.like",
                    "novia",
                    serde_json::json!({"$type": "app.bsky.feed.like", "subject": {"uri": format!("at://{author}/app.bsky.feed.post/viapost2"), "cid": cid}, "createdAt": ts}),
                ),
            ),
            (
                b"v3".to_vec(),
                job(
                    "app.bsky.feed.repost",
                    "withvia",
                    serde_json::json!({"$type": "app.bsky.feed.repost", "subject": subject, "via": via, "createdAt": ts}),
                ),
            ),
            (
                b"v4".to_vec(),
                job(
                    "app.bsky.graph.follow",
                    "withvia",
                    serde_json::json!({"$type": "app.bsky.graph.follow", "subject": author, "via": via, "createdAt": ts}),
                ),
            ),
        ];
        let (results, batch_failed) =
            IndexerManager::process_jobs_batch(&pool, &jobs, false, false).await;
        assert!(!batch_failed);
        for (_, r) in &results {
            assert!(r.is_ok(), "job failed: {r:?}");
        }

        let client = pool.get().await.unwrap();
        for (table, coll, rkey, expect_via) in [
            ("\"like\"", "app.bsky.feed.like", "withvia", true),
            ("\"like\"", "app.bsky.feed.like", "novia", false),
            ("repost", "app.bsky.feed.repost", "withvia", true),
            ("follow", "app.bsky.graph.follow", "withvia", true),
        ] {
            let uri = format!("at://{actor}/{coll}/{rkey}");
            let row = client
                .query_one(
                    &format!("SELECT via, \"viaCid\" FROM {table} WHERE uri = $1"),
                    &[&uri],
                )
                .await
                .unwrap();
            let got_via: Option<String> = row.get(0);
            let got_via_cid: Option<String> = row.get(1);
            if expect_via {
                assert_eq!(got_via.as_deref(), Some(via_uri.as_str()), "{uri}");
                assert_eq!(got_via_cid.as_deref(), Some(cid), "{uri}");
            } else {
                assert!(got_via.is_none() && got_via_cid.is_none(), "{uri}");
            }
        }

        let single_actor = "did:plc:wintermute-test-via-single";
        cleanup_test_data(&pool, single_actor).await;
        for (coll, record) in [
            (
                "app.bsky.feed.like",
                serde_json::json!({"$type": "app.bsky.feed.like", "subject": subject, "via": via, "createdAt": ts}),
            ),
            (
                "app.bsky.feed.repost",
                serde_json::json!({"$type": "app.bsky.feed.repost", "subject": subject, "via": via, "createdAt": ts}),
            ),
        ] {
            let single_job = IndexJob {
                uri: format!("at://{single_actor}/{coll}/selfvia"),
                ..job(coll, "selfvia", record)
            };
            IndexerManager::process_job(&pool, &single_job, false)
                .await
                .unwrap();
        }

        let notif_rows = client
            .query(
                "SELECT author, reason FROM notification WHERE did = $1 ORDER BY author, reason",
                &[&author],
            )
            .await
            .unwrap();
        let notifs: Vec<(String, String)> =
            notif_rows.iter().map(|r| (r.get(0), r.get(1))).collect();
        assert_eq!(
            notifs,
            vec![
                (actor.to_owned(), "follow".to_owned()),
                (actor.to_owned(), "like".to_owned()),
                (actor.to_owned(), "like".to_owned()),
                (actor.to_owned(), "repost".to_owned()),
                (single_actor.to_owned(), "like".to_owned()),
                (single_actor.to_owned(), "repost".to_owned()),
            ]
        );
        drop(client);

        for did in [author, actor, single_actor] {
            cleanup_test_data(&pool, did).await;
        }
    }

    #[test]
    fn sort_at_is_the_earlier_of_created_at_and_indexed_at() {
        let earlier = "2024-01-02T03:04:05.000Z";
        let later = "2026-08-04T00:00:00.000Z";
        let times = |created: &str, indexed: &str| {
            IndexerManager::created_and_sort_at(&serde_json::json!({"createdAt": created}), indexed)
        };
        assert_eq!(
            times(earlier, later),
            (earlier.to_owned(), earlier.to_owned())
        );
        assert_eq!(
            times(later, earlier),
            (later.to_owned(), earlier.to_owned())
        );
        assert_eq!(times(later, later), (later.to_owned(), later.to_owned()));
        assert_eq!(
            IndexerManager::created_and_sort_at(&serde_json::json!({}), later),
            (later.to_owned(), later.to_owned())
        );
    }

    #[test]
    fn created_at_is_normalized_before_it_is_compared() {
        let indexed = "2026-08-04T00:00:00.000Z";
        let times = |created: &str| {
            IndexerManager::created_and_sort_at(&serde_json::json!({"createdAt": created}), indexed)
        };
        let both = |value: &str| (value.to_owned(), value.to_owned());
        assert_eq!(
            times("2024-01-02T12:04:05+09:00"),
            both("2024-01-02T03:04:05.000Z")
        );
        assert_eq!(
            times("2024-01-02T03:04:05.123456Z"),
            both("2024-01-02T03:04:05.123Z")
        );
        assert_eq!(
            times("2024-01-02T03:04:05"),
            both("2024-01-02T03:04:05.000Z")
        );
        assert_eq!(
            times("Tue, 02 Jan 2024 03:04:05 GMT"),
            both("2024-01-02T03:04:05.000Z")
        );
        assert_eq!(
            times("2026-08-03T23:30:00-05:00"),
            ("2026-08-04T04:30:00.000Z".to_owned(), indexed.to_owned())
        );
        for malformed in ["", "!x", "next tuesday"] {
            assert_eq!(times(malformed), both("1970-01-01T00:00:00.000Z"));
        }
    }

    #[tokio::test]
    async fn subject_records_sort_at_record_time_on_both_paths() {
        assert_subject_records_sort_at(
            "sortat",
            "2024-01-02T03:04:05.000Z",
            "2024-01-02T03:04:05.000Z",
        )
        .await;
    }

    #[tokio::test]
    async fn subject_records_normalize_created_at_on_both_paths() {
        assert_subject_records_sort_at(
            "sortat-offset",
            "2024-01-02T12:04:05+09:00",
            "2024-01-02T03:04:05.000Z",
        )
        .await;
        assert_subject_records_sort_at("sortat-malformed", "!x", "1970-01-01T00:00:00.000Z").await;
    }

    async fn assert_subject_records_sort_at(tag: &str, created: &str, expected_sort_at: &str) {
        use crate::types::{IndexJob, WriteAction};

        let pool = setup_test_pool();
        let author = &format!("did:plc:wintermute-test-{tag}-author");
        let reposter = &format!("did:plc:wintermute-test-{tag}-reposter");
        let actor = &format!("did:plc:wintermute-test-{tag}-actor");
        for did in [author, reposter, actor] {
            cleanup_test_data(&pool, did).await;
        }
        let client = pool.get().await.unwrap();
        for did in [author, reposter, actor] {
            client
                .execute(
                    "INSERT INTO actor (did, \"indexedAt\") VALUES ($1, NOW()) \
                     ON CONFLICT (did) DO NOTHING",
                    &[&did],
                )
                .await
                .unwrap();
        }
        drop(client);

        let cid = "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4";
        let indexed = "2026-08-04T00:00:00.000Z";
        let via = format!("at://{reposter}/app.bsky.feed.repost/sortatvia");
        let job = |collection: &str, rkey: &str, record: serde_json::Value| IndexJob {
            uri: format!("at://{actor}/{collection}/{rkey}"),
            cid: cid.to_owned(),
            action: WriteAction::Create,
            record: Some(record),
            indexed_at: indexed.to_owned(),
            rev: "3a".to_owned(),
            provenance: None,
        };
        let subject_record = |kind: &str, post: &str| {
            serde_json::json!({
                "$type": kind,
                "subject": {"uri": format!("at://{author}/app.bsky.feed.post/{post}"), "cid": cid},
                "via": {"uri": via, "cid": cid},
                "createdAt": created
            })
        };
        let follow_record = |subject: &str| {
            serde_json::json!({
                "$type": "app.bsky.graph.follow", "subject": subject, "createdAt": created
            })
        };

        for single in [
            job(
                "app.bsky.feed.like",
                "single",
                subject_record("app.bsky.feed.like", "one"),
            ),
            job(
                "app.bsky.feed.repost",
                "single",
                subject_record("app.bsky.feed.repost", "one"),
            ),
            job("app.bsky.graph.follow", "single", follow_record(author)),
        ] {
            IndexerManager::process_job(&pool, &single, true)
                .await
                .unwrap();
        }

        let batch = vec![
            (
                b"b1".to_vec(),
                job(
                    "app.bsky.feed.like",
                    "batch",
                    subject_record("app.bsky.feed.like", "two"),
                ),
            ),
            (
                b"b2".to_vec(),
                job(
                    "app.bsky.feed.repost",
                    "batch",
                    subject_record("app.bsky.feed.repost", "two"),
                ),
            ),
            (
                b"b3".to_vec(),
                job("app.bsky.graph.follow", "batch", follow_record(reposter)),
            ),
        ];
        let (results, batch_failed) =
            IndexerManager::process_jobs_batch(&pool, &batch, false, true).await;
        assert!(!batch_failed);
        for (_, r) in &results {
            assert!(r.is_ok(), "job failed: {r:?}");
        }

        let client = pool.get().await.unwrap();
        let rows = client
            .query(
                "SELECT \"recordUri\", did, reason, \"sortAt\" FROM notification \
                 WHERE author = $1 ORDER BY \"recordUri\", reason",
                &[&actor],
            )
            .await
            .unwrap();
        let got: Vec<(String, String, String, String)> = rows
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
            .collect();
        let uri = |collection: &str, rkey: &str| format!("at://{actor}/{collection}/{rkey}");
        let row = |record_uri: String, did: &str, reason: &str| {
            (
                record_uri,
                did.to_owned(),
                reason.to_owned(),
                expected_sort_at.to_owned(),
            )
        };
        let expected = vec![
            row(uri("app.bsky.feed.like", "batch"), author, "like"),
            row(
                uri("app.bsky.feed.like", "batch"),
                reposter,
                "like-via-repost",
            ),
            row(uri("app.bsky.feed.like", "single"), author, "like"),
            row(
                uri("app.bsky.feed.like", "single"),
                reposter,
                "like-via-repost",
            ),
            row(uri("app.bsky.feed.repost", "batch"), author, "repost"),
            row(
                uri("app.bsky.feed.repost", "batch"),
                reposter,
                "repost-via-repost",
            ),
            row(uri("app.bsky.feed.repost", "single"), author, "repost"),
            row(
                uri("app.bsky.feed.repost", "single"),
                reposter,
                "repost-via-repost",
            ),
            row(uri("app.bsky.graph.follow", "batch"), reposter, "follow"),
            row(uri("app.bsky.graph.follow", "single"), author, "follow"),
        ];
        assert_eq!(got, expected);

        for table in ["\"like\"", "repost", "follow"] {
            let created_ats: Vec<String> = client
                .query(
                    &format!("SELECT \"createdAt\" FROM {table} WHERE creator = $1"),
                    &[&actor],
                )
                .await
                .unwrap()
                .iter()
                .map(|r| r.get(0))
                .collect();
            assert_eq!(created_ats, vec![expected_sort_at; 2], "{table}");
        }
        let feed_sort_ats: Vec<String> = client
            .query(
                "SELECT \"sortAt\" FROM feed_item WHERE \"originatorDid\" = $1 AND type = 'repost'",
                &[&actor],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(feed_sort_ats, vec![expected_sort_at; 2]);
        drop(client);

        for did in [author, reposter, actor] {
            cleanup_test_data(&pool, did).await;
        }
    }

    #[tokio::test]
    async fn skip_boilerplate_omits_record_rows_with_exact_effects() {
        use crate::types::{IndexJob, WriteAction};

        let pool = setup_test_pool();
        let author = "did:plc:wintermute-test-skip-author";
        let liker = "did:plc:wintermute-test-skip-liker";
        for did in [author, liker] {
            cleanup_test_data(&pool, did).await;
        }
        let client = pool.get().await.unwrap();
        for did in [author, liker] {
            client
                .execute(
                    "INSERT INTO actor (did, \"indexedAt\") VALUES ($1, NOW()) \
                     ON CONFLICT (did) DO NOTHING",
                    &[&did],
                )
                .await
                .unwrap();
        }
        drop(client);

        let cid = "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4";
        let ts = "2026-08-04T00:00:00.000Z";
        let post_uri = format!("at://{author}/app.bsky.feed.post/skippost");
        let like_uri = format!("at://{liker}/app.bsky.feed.like/skiplike");

        let jobs = vec![
            (
                b"s1".to_vec(),
                IndexJob {
                    uri: post_uri.clone(),
                    cid: cid.to_owned(),
                    action: WriteAction::Create,
                    record: Some(serde_json::json!({
                        "$type": "app.bsky.feed.post", "text": "skip test", "createdAt": ts
                    })),
                    indexed_at: ts.to_owned(),
                    rev: "3a".to_owned(),
                    provenance: None,
                },
            ),
            (
                b"s2".to_vec(),
                IndexJob {
                    uri: like_uri.clone(),
                    cid: cid.to_owned(),
                    action: WriteAction::Create,
                    record: Some(serde_json::json!({
                        "$type": "app.bsky.feed.like",
                        "subject": {"uri": post_uri, "cid": cid},
                        "createdAt": ts
                    })),
                    indexed_at: ts.to_owned(),
                    rev: "3a".to_owned(),
                    provenance: None,
                },
            ),
        ];

        let (results, batch_failed) =
            IndexerManager::process_jobs_batch(&pool, &jobs, false, true).await;
        assert!(!batch_failed);
        for (_, r) in &results {
            assert!(r.is_ok(), "job failed: {r:?}");
        }

        let client = pool.get().await.unwrap();
        let record_rows: i64 = client
            .query_one(
                "SELECT count(*) FROM record WHERE uri = ANY($1)",
                &[&vec![post_uri.clone(), like_uri.clone()]],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(record_rows, 1, "only the post belongs in the record table");
        let post_record: i64 = client
            .query_one("SELECT count(*) FROM record WHERE uri = $1", &[&post_uri])
            .await
            .unwrap()
            .get(0);
        assert_eq!(post_record, 1);
        let like_row: i64 = client
            .query_one("SELECT count(*) FROM \"like\" WHERE uri = $1", &[&like_uri])
            .await
            .unwrap()
            .get(0);
        assert_eq!(like_row, 1, "typed like row must exist without record row");
        let like_count: i64 = client
            .query_one(
                "SELECT COALESCE((SELECT \"likeCount\" FROM post_agg WHERE uri = $1), 0)",
                &[&post_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(like_count, 1);
        let notif: i64 = client
            .query_one(
                "SELECT count(*) FROM notification WHERE did = $1 AND \"recordUri\" = $2",
                &[&author, &like_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(notif, 1, "like notification must exist");
        drop(client);

        // Replay: idempotent without the record gate.
        let (replay_results, replay_failed) =
            IndexerManager::process_jobs_batch(&pool, &jobs, false, true).await;
        assert!(!replay_failed);
        for (_, r) in &replay_results {
            assert!(r.is_ok());
        }
        let client = pool.get().await.unwrap();
        let like_count: i64 = client
            .query_one(
                "SELECT COALESCE((SELECT \"likeCount\" FROM post_agg WHERE uri = $1), 0)",
                &[&post_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(like_count, 1, "replay must not double count");
        drop(client);

        // Delete the like with the flag on: typed row gone, count exact.
        let delete_jobs = vec![(
            b"s3".to_vec(),
            IndexJob {
                uri: like_uri.clone(),
                cid: String::new(),
                action: WriteAction::Delete,
                record: None,
                indexed_at: ts.to_owned(),
                rev: "3b".to_owned(),
                provenance: None,
            },
        )];
        let (del_results, del_failed) =
            IndexerManager::process_jobs_batch(&pool, &delete_jobs, false, true).await;
        assert!(!del_failed);
        for (_, r) in &del_results {
            assert!(r.is_ok());
        }
        let client = pool.get().await.unwrap();
        let like_row: i64 = client
            .query_one("SELECT count(*) FROM \"like\" WHERE uri = $1", &[&like_uri])
            .await
            .unwrap()
            .get(0);
        assert_eq!(like_row, 0, "typed like row must be deleted");
        let like_count: i64 = client
            .query_one(
                "SELECT COALESCE((SELECT \"likeCount\" FROM post_agg WHERE uri = $1), 0)",
                &[&post_uri],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(like_count, 0, "likeCount must return to zero");
        drop(client);

        for did in [author, liker] {
            cleanup_test_data(&pool, did).await;
        }
    }

    fn prune_seed(
        did: &str,
        collection: &str,
        rkey: &str,
        record: serde_json::Value,
        indexed_at: &str,
        rev: &str,
    ) -> crate::types::IndexJob {
        crate::types::IndexJob {
            action: WriteAction::Create,
            uri: format!("at://{did}/{collection}/{rkey}"),
            cid: format!("bafyprune{rkey}"),
            rev: rev.to_owned(),
            record: Some(record),
            indexed_at: indexed_at.to_owned(),
            provenance: None,
        }
    }

    async fn prune_reset(pool: &Pool, did: &str) {
        cleanup_test_data(pool, did).await;
        let client = pool.get().await.unwrap();
        client
            .execute("DELETE FROM actor_block WHERE creator = $1", &[&did])
            .await
            .unwrap();
        client
            .execute(
                "DELETE FROM wintermute.reconcile_fence WHERE did = $1",
                &[&did],
            )
            .await
            .unwrap();
    }

    fn prune_repo(present: &std::collections::HashSet<String>) -> Vec<(String, String)> {
        present
            .iter()
            .map(|uri| (uri.clone(), String::new()))
            .collect()
    }

    async fn prune_diff(
        pool: &Pool,
        did: &str,
        repo: &[(String, String)],
        cutoff: &str,
    ) -> crate::reconcile::prune::Diff {
        let uris = repo.iter().map(|(uri, _)| uri.as_str());
        crate::reconcile::prune::Indexed::load(pool, did, uris)
            .await
            .unwrap()
            .diff(repo, cutoff, true)
    }

    async fn prune_run(
        pool: &Pool,
        did: &str,
        present: &std::collections::HashSet<String>,
        rev: &str,
    ) -> crate::reconcile::prune::Pruned {
        let diff = prune_diff(pool, did, &prune_repo(present), PRUNE_CUTOFF).await;
        crate::reconcile::prune::prune(pool, did, &diff.delete, rev, PRUNE_CUTOFF, true)
            .await
            .unwrap()
    }

    async fn prune_indexed(pool: &Pool, did: &str) -> Vec<String> {
        prune_diff(pool, did, &[], "9999-01-01T00:00:00.000Z")
            .await
            .delete
    }

    const PRUNE_OLD: &str = "2024-01-01T00:00:00.000Z";
    const PRUNE_CUTOFF: &str = "2025-01-01T00:00:00.000Z";
    const PRUNE_NEW: &str = "2026-01-01T00:00:00.000Z";

    #[tokio::test]
    async fn prune_removes_what_the_export_lacks() {
        use crate::reconcile::prune::Pruned;
        use serde_json::json;

        let pool = setup_test_pool();
        let did = "did:plc:pruneabsent";
        prune_reset(&pool, did).await;

        let like = |rkey: &str| json!({"subject": {"uri": format!("at://did:plc:prunesubject/app.bsky.feed.post/{rkey}"), "cid": "bafytest"}, "createdAt": PRUNE_OLD});
        let seeds = [
            (
                "app.bsky.feed.post",
                "keep",
                json!({"text": "kept", "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.feed.post",
                "gone",
                json!({"text": "deleted", "createdAt": PRUNE_OLD}),
            ),
            ("app.bsky.feed.like", "keep", like("a")),
            ("app.bsky.feed.like", "gone", like("b")),
            ("app.bsky.feed.repost", "gone", like("c")),
            (
                "app.bsky.graph.follow",
                "gone",
                json!({"subject": "did:plc:prunesubject", "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.graph.block",
                "gone",
                json!({"subject": "did:plc:prunesubject", "createdAt": PRUNE_OLD}),
            ),
        ];
        for (collection, rkey, record) in seeds {
            let job = prune_seed(did, collection, rkey, record, PRUNE_OLD, "3a");
            IndexerManager::process_job(&pool, &job, true)
                .await
                .unwrap();
        }
        assert_eq!(prune_indexed(&pool, did).await.len(), 7);

        let kept = [
            format!("at://{did}/app.bsky.feed.like/keep"),
            format!("at://{did}/app.bsky.feed.post/keep"),
        ];
        let present: std::collections::HashSet<String> = kept.iter().cloned().collect();
        let pruned = prune_run(&pool, did, &present, "3b").await;
        assert_eq!(
            pruned,
            Pruned {
                absent: 5,
                remaining: 0,
                ..Pruned::default()
            }
        );
        assert_eq!(prune_indexed(&pool, did).await, kept);
        let client = pool.get().await.unwrap();
        let posts: i64 = client
            .query_one("SELECT COUNT(*) FROM post WHERE creator = $1", &[&did])
            .await
            .unwrap()
            .get(0);
        assert_eq!(posts, 1);

        let again = prune_run(&pool, did, &present, "3b").await;
        assert_eq!(
            again,
            Pruned {
                absent: 0,
                remaining: 0,
                ..Pruned::default()
            }
        );
        prune_reset(&pool, did).await;
    }

    #[tokio::test]
    async fn prune_leaves_newer_and_space_records() {
        use crate::reconcile::prune::Pruned;
        use serde_json::json;

        let pool = setup_test_pool();
        let did = "did:plc:prunenewer";
        prune_reset(&pool, did).await;

        let like = |rkey: &str| json!({"subject": {"uri": format!("at://did:plc:prunesubject/app.bsky.feed.post/{rkey}"), "cid": "bafytest"}, "createdAt": PRUNE_OLD});
        let seeds = [
            ("app.bsky.feed.like", "late", like("d"), PRUNE_NEW, "3a"),
            ("app.bsky.feed.like", "space", like("e"), PRUNE_OLD, "3a"),
            (
                "app.bsky.feed.post",
                "ahead",
                json!({"text": "newer", "createdAt": PRUNE_OLD}),
                PRUNE_OLD,
                "3z",
            ),
            (
                "app.bsky.graph.follow",
                "gone",
                json!({"subject": "did:plc:prunesubject", "createdAt": PRUNE_OLD}),
                PRUNE_OLD,
                "3a",
            ),
        ];
        for (collection, rkey, record, indexed_at, rev) in seeds {
            let job = prune_seed(did, collection, rkey, record, indexed_at, rev);
            IndexerManager::process_job(&pool, &job, true)
                .await
                .unwrap();
        }
        let client = pool.get().await.unwrap();
        client
            .execute(
                "UPDATE \"like\" SET space_uri = 'at://did:plc:prunesubject/space' WHERE uri = $1",
                &[&format!("at://{did}/app.bsky.feed.like/space")],
            )
            .await
            .unwrap();

        let pruned = prune_run(&pool, did, &std::collections::HashSet::new(), "3b").await;
        assert_eq!(
            pruned,
            Pruned {
                absent: 2,
                remaining: 1,
                ..Pruned::default()
            }
        );
        assert_eq!(
            prune_indexed(&pool, did).await,
            [
                format!("at://{did}/app.bsky.feed.like/late"),
                format!("at://{did}/app.bsky.feed.post/ahead"),
            ]
        );
        let likes: i64 = client
            .query_one("SELECT COUNT(*) FROM \"like\" WHERE creator = $1", &[&did])
            .await
            .unwrap()
            .get(0);
        assert_eq!(likes, 2);
        prune_reset(&pool, did).await;
    }

    #[tokio::test]
    async fn a_recreated_follow_takes_over_when_the_stale_one_is_pruned() {
        use serde_json::json;

        let pool = setup_test_pool();
        let did = "did:plc:prunerecreated";
        prune_reset(&pool, did).await;
        let follow = json!({"subject": "did:plc:prunesubject", "createdAt": PRUNE_OLD});
        let stale = prune_seed(
            did,
            "app.bsky.graph.follow",
            "stale",
            follow.clone(),
            PRUNE_OLD,
            "3a",
        );
        let recreated = prune_seed(
            did,
            "app.bsky.graph.follow",
            "recreated",
            follow,
            PRUNE_NEW,
            "3b",
        );
        IndexerManager::process_job(&pool, &stale, true)
            .await
            .unwrap();

        // The re-created follow is stored as a duplicate while the stale row holds the relationship.
        IndexerManager::process_job(&pool, &recreated, true)
            .await
            .unwrap();
        let client = pool.get().await.unwrap();
        let follows = async || -> Vec<String> {
            client
                .query("SELECT uri FROM follow WHERE creator = $1", &[&did])
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.get(0))
                .collect()
        };
        assert_eq!(follows().await, vec![stale.uri.clone()]);
        assert_eq!(prune_indexed(&pool, did).await.len(), 2);

        let present = std::collections::HashSet::from([recreated.uri.clone()]);
        prune_run(&pool, did, &present, "3b").await;
        assert_eq!(follows().await, vec![recreated.uri]);
        prune_reset(&pool, did).await;
    }

    #[tokio::test]
    async fn a_record_is_written_unless_every_table_holds_it() {
        use serde_json::json;

        let pool = setup_test_pool();
        let did = "did:plc:pruneholds";
        prune_reset(&pool, did).await;

        let subject =
            json!({"uri": "at://did:plc:prunesubject/app.bsky.feed.post/one", "cid": "bafytest"});
        let post = prune_seed(
            did,
            "app.bsky.feed.post",
            "one",
            json!({"text": "kept", "createdAt": PRUNE_OLD}),
            PRUNE_OLD,
            "3a",
        );
        let like = prune_seed(
            did,
            "app.bsky.feed.like",
            "one",
            json!({"subject": subject, "createdAt": PRUNE_OLD}),
            PRUNE_OLD,
            "3a",
        );
        let repo = vec![
            (post.uri.clone(), post.cid.clone()),
            (like.uri.clone(), like.cid.clone()),
        ];
        let both = std::collections::HashSet::from([post.uri.clone(), like.uri.clone()]);
        assert_eq!(
            prune_diff(&pool, did, &repo, PRUNE_CUTOFF).await.write,
            both
        );

        for job in [&post, &like] {
            IndexerManager::process_job(&pool, job, true).await.unwrap();
        }
        let diff = prune_diff(&pool, did, &repo, PRUNE_CUTOFF).await;
        assert!(diff.write.is_empty() && diff.delete.is_empty());

        // With boilerplate stored, a like also needs its record row.
        let uris = repo.iter().map(|(uri, _)| uri.as_str());
        let stored = crate::reconcile::prune::Indexed::load(&pool, did, uris)
            .await
            .unwrap()
            .diff(&repo, PRUNE_CUTOFF, false);
        assert_eq!(
            stored.write,
            std::collections::HashSet::from([like.uri.clone()])
        );

        // A changed record is written again.
        let edited = vec![(post.uri.clone(), "bafychanged".to_owned())];
        assert_eq!(
            prune_diff(&pool, did, &edited, PRUNE_CUTOFF).await.write,
            std::collections::HashSet::from([post.uri.clone()])
        );

        // A collection with no table of its own is held by its record row.
        let declaration = prune_seed(
            did,
            "chat.bsky.actor.declaration",
            "self",
            json!({"allowIncoming": "all"}),
            PRUNE_OLD,
            "3a",
        );
        let declared = vec![(declaration.uri.clone(), declaration.cid.clone())];
        assert_eq!(
            prune_diff(&pool, did, &declared, PRUNE_CUTOFF)
                .await
                .write
                .len(),
            1
        );
        IndexerManager::process_job(&pool, &declaration, true)
            .await
            .unwrap();
        assert!(
            prune_diff(&pool, did, &declared, PRUNE_CUTOFF)
                .await
                .write
                .is_empty()
        );

        // A post whose own row is gone is written again, record row or not.
        let client = pool.get().await.unwrap();
        client
            .execute("DELETE FROM post WHERE uri = $1", &[&post.uri])
            .await
            .unwrap();
        assert_eq!(
            prune_diff(&pool, did, &repo, PRUNE_CUTOFF).await.write,
            std::collections::HashSet::from([post.uri.clone()])
        );
        prune_reset(&pool, did).await;
    }

    #[tokio::test]
    async fn a_recreated_list_item_takes_over_when_the_stale_one_is_pruned() {
        use serde_json::json;

        let pool = setup_test_pool();
        let did = "did:plc:prunelistitem";
        prune_reset(&pool, did).await;
        let client = pool.get().await.unwrap();
        client
            .execute("DELETE FROM list_item WHERE creator = $1", &[&did])
            .await
            .unwrap();
        let item = json!({"list": format!("at://{did}/app.bsky.graph.list/l"), "subject": "did:plc:prunesubject", "createdAt": PRUNE_OLD});
        let stale = prune_seed(
            did,
            "app.bsky.graph.listitem",
            "stale",
            item.clone(),
            PRUNE_OLD,
            "3a",
        );
        let recreated = prune_seed(
            did,
            "app.bsky.graph.listitem",
            "recreated",
            item,
            PRUNE_OLD,
            "3b",
        );
        for job in [&stale, &recreated] {
            IndexerManager::process_job(&pool, job, true).await.unwrap();
        }

        // The re-created item is stored as a duplicate while the stale row holds the relationship.
        let repo = vec![(recreated.uri.clone(), recreated.cid.clone())];
        let diff = prune_diff(&pool, did, &repo, PRUNE_CUTOFF).await;
        assert_eq!(diff.delete, [stale.uri.clone()]);
        assert!(diff.write.is_empty());

        crate::reconcile::prune::prune(&pool, did, &diff.delete, "3b", PRUNE_CUTOFF, true)
            .await
            .unwrap();
        let indexed: String = client
            .query_one("SELECT uri FROM list_item WHERE creator = $1", &[&did])
            .await
            .unwrap()
            .get(0);
        assert_eq!(indexed, recreated.uri);
        let settled = prune_diff(&pool, did, &repo, PRUNE_CUTOFF).await;
        assert!(settled.write.is_empty() && settled.delete.is_empty());
        client
            .execute("DELETE FROM list_item WHERE creator = $1", &[&did])
            .await
            .unwrap();
        prune_reset(&pool, did).await;
    }

    #[tokio::test]
    async fn an_edited_threadgate_settles_after_one_write() {
        use serde_json::json;

        let pool = setup_test_pool();
        let did = "did:plc:prunegate";
        prune_reset(&pool, did).await;
        let client = pool.get().await.unwrap();
        client
            .execute("DELETE FROM thread_gate WHERE creator = $1", &[&did])
            .await
            .unwrap();
        let gate = json!({"post": format!("at://{did}/app.bsky.feed.post/p"), "allow": [], "createdAt": PRUNE_OLD});
        let first = prune_seed(
            did,
            "app.bsky.feed.threadgate",
            "p",
            gate.clone(),
            PRUNE_OLD,
            "3a",
        );
        IndexerManager::process_job(&pool, &first, true)
            .await
            .unwrap();

        // The edit changes the record's CID; the gate's own row keeps the old one.
        let mut edited = first.clone();
        edited.cid = "bafypruneedited".to_owned();
        let repo = vec![(edited.uri.clone(), edited.cid.clone())];
        assert_eq!(
            prune_diff(&pool, did, &repo, PRUNE_CUTOFF).await.write,
            std::collections::HashSet::from([edited.uri.clone()])
        );
        IndexerManager::process_job(&pool, &edited, true)
            .await
            .unwrap();
        assert!(
            prune_diff(&pool, did, &repo, PRUNE_CUTOFF)
                .await
                .write
                .is_empty()
        );
        client
            .execute("DELETE FROM thread_gate WHERE creator = $1", &[&did])
            .await
            .unwrap();
        prune_reset(&pool, did).await;
    }

    #[tokio::test]
    async fn an_edit_replaces_the_own_row_only_where_the_table_says_so() {
        use crate::indexer::tables::tables_for;
        use serde_json::json;

        let pool = setup_test_pool();
        let did = "did:plc:pruneedits";
        prune_reset(&pool, did).await;
        let client = pool.get().await.unwrap();
        let subject =
            json!({"uri": "at://did:plc:prunesubject/app.bsky.feed.post/one", "cid": "bafytest"});
        let list = format!("at://{did}/app.bsky.graph.list/one");
        let post = format!("at://{did}/app.bsky.feed.post/one");
        let records = [
            (
                "app.bsky.feed.post",
                "one",
                json!({"text": "t", "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.feed.like",
                "one",
                json!({"subject": subject, "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.feed.repost",
                "one",
                json!({"subject": subject, "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.graph.follow",
                "one",
                json!({"subject": "did:plc:prunesubject", "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.graph.block",
                "one",
                json!({"subject": "did:plc:prunesubject", "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.actor.profile",
                "self",
                json!({"displayName": "n", "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.graph.list",
                "one",
                json!({"name": "n", "purpose": "app.bsky.graph.defs#curatelist", "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.graph.listitem",
                "one",
                json!({"list": list, "subject": "did:plc:prunesubject", "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.graph.listblock",
                "one",
                json!({"subject": list, "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.feed.threadgate",
                "one",
                json!({"post": post, "allow": [], "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.feed.postgate",
                "one",
                json!({"post": post, "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.feed.generator",
                "one",
                json!({"did": "did:web:prune.example", "displayName": "n", "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.labeler.service",
                "self",
                json!({"policies": {"labelValues": []}, "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.graph.starterpack",
                "one",
                json!({"name": "n", "list": list, "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.graph.verification",
                "one",
                json!({"subject": "did:plc:prunesubject", "handle": "s.test", "displayName": "n", "createdAt": PRUNE_OLD}),
            ),
        ];
        for (collection, _, _) in &records {
            let table = tables_for(collection).unwrap().own.name;
            let sql = format!("DELETE FROM {table} WHERE creator = $1");
            client.execute(&sql, &[&did]).await.unwrap();
        }

        for (collection, rkey, record) in records {
            let tables = tables_for(collection).unwrap();
            let first = prune_seed(did, collection, rkey, record, PRUNE_OLD, "3a");
            let mut edited = first.clone();
            edited.cid = "bafypruneedited".to_owned();
            edited.rev = "3b".to_owned();
            for job in [&first, &edited] {
                IndexerManager::process_job(&pool, job, true).await.unwrap();
            }
            let sql = format!("SELECT cid FROM {} WHERE uri = $1", tables.own.name);
            let cid: String = client.query_one(&sql, &[&first.uri]).await.unwrap().get(0);
            assert_eq!(
                cid == edited.cid,
                tables.edit_replaces_own_row,
                "{collection}"
            );

            // Either way the edited record is settled after that one write.
            let repo = vec![(edited.uri.clone(), edited.cid.clone())];
            assert!(
                prune_diff(&pool, did, &repo, PRUNE_CUTOFF)
                    .await
                    .write
                    .is_empty(),
                "{collection}"
            );
            let sql = format!("DELETE FROM {} WHERE creator = $1", tables.own.name);
            client.execute(&sql, &[&did]).await.unwrap();
        }
        prune_reset(&pool, did).await;
    }

    #[tokio::test]
    async fn only_the_self_record_has_a_row_in_a_self_keyed_table() {
        use crate::indexer::tables::tables_for;
        use serde_json::json;

        let pool = setup_test_pool();
        let client = pool.get().await.unwrap();
        let records = [
            (
                "app.bsky.labeler.service",
                json!({"policies": {"labelValues": []}, "createdAt": PRUNE_OLD}),
            ),
            (
                "app.bsky.actor.profile",
                json!({"displayName": "n", "createdAt": PRUNE_OLD}),
            ),
        ];
        let paths = [
            (false, "did:plc:pruneselfkeyed"),
            (true, "did:plc:pruneselfkeyedbatch"),
        ];
        for (batch, did) in paths {
            prune_reset(&pool, did).await;
            let mut repo = Vec::new();
            for (collection, record) in &records {
                let jobs = ["self", "other"]
                    .map(|rkey| prune_seed(did, collection, rkey, record.clone(), PRUNE_OLD, "3a"));
                if batch {
                    let keyed: Vec<_> = jobs
                        .iter()
                        .map(|job| (job.uri.clone().into_bytes(), job.clone()))
                        .collect();
                    let (results, failed) =
                        IndexerManager::process_jobs_batch(&pool, &keyed, false, true).await;
                    assert!(!failed, "{collection}");
                    assert_eq!(results.len(), 2, "{collection}");
                    for (_, result) in &results {
                        assert!(result.is_ok(), "{collection}: {result:?}");
                    }
                } else {
                    for job in &jobs {
                        IndexerManager::process_job(&pool, job, true).await.unwrap();
                    }
                }

                let table = tables_for(collection).unwrap().own.name;
                let sql = format!("SELECT uri FROM {table} WHERE creator = $1");
                let rows = client.query(&sql, &[&did]).await.unwrap();
                let uris: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
                assert_eq!(uris, [jobs[0].uri.clone()], "{collection} batch={batch}");

                // The other record is stored all the same and is owed no row.
                repo.extend(jobs.iter().map(|job| (job.uri.clone(), job.cid.clone())));
                let diff = prune_diff(&pool, did, &repo, PRUNE_CUTOFF).await;
                assert!(
                    diff.write.is_empty() && diff.delete.is_empty(),
                    "{collection} batch={batch}"
                );
            }
            let stored: i64 = client
                .query_one("SELECT count(*) FROM record WHERE did = $1", &[&did])
                .await
                .unwrap()
                .get(0);
            assert_eq!(stored, 4, "batch={batch}");
            prune_reset(&pool, did).await;
        }
    }

    #[tokio::test]
    async fn an_outdated_profile_row_is_written_again() {
        use serde_json::json;

        let pool = setup_test_pool();
        let did = "did:plc:pruneprofile";
        prune_reset(&pool, did).await;
        let client = pool.get().await.unwrap();
        client
            .execute("DELETE FROM profile WHERE creator = $1", &[&did])
            .await
            .unwrap();
        let profile = prune_seed(
            did,
            "app.bsky.actor.profile",
            "self",
            json!({"displayName": "new", "createdAt": PRUNE_OLD}),
            PRUNE_OLD,
            "3a",
        );
        IndexerManager::process_job(&pool, &profile, true)
            .await
            .unwrap();

        // The record row took the edit; the profile row did not.
        client
            .execute(
                "UPDATE profile SET cid = 'bafypruneold' WHERE uri = $1",
                &[&profile.uri],
            )
            .await
            .unwrap();
        let repo = vec![(profile.uri.clone(), profile.cid.clone())];
        assert_eq!(
            prune_diff(&pool, did, &repo, PRUNE_CUTOFF).await.write,
            std::collections::HashSet::from([profile.uri.clone()])
        );
        IndexerManager::process_job(&pool, &profile, true)
            .await
            .unwrap();
        assert!(
            prune_diff(&pool, did, &repo, PRUNE_CUTOFF)
                .await
                .write
                .is_empty()
        );
        client
            .execute("DELETE FROM profile WHERE creator = $1", &[&did])
            .await
            .unwrap();
        prune_reset(&pool, did).await;
    }

    #[tokio::test]
    async fn tables_listed_by_creator_have_an_index_on_it() {
        use crate::indexer::tables::COLLECTIONS;
        use crate::reconcile::prune::{READ_BY_URI, own_table};

        let pool = setup_test_pool();
        let client = pool.get().await.unwrap();
        let mut listed = 0;
        for tables in COLLECTIONS {
            let Some(table) = own_table(tables.collection) else {
                continue;
            };
            let led_by_creator: bool = client
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_index i \
                       JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0] \
                      WHERE i.indrelid = to_regclass($1) AND a.attname = 'creator')",
                    &[&table],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(led_by_creator, !READ_BY_URI.contains(&table), "{table}");
            listed += 1;
        }
        assert_eq!(listed, 15);
    }

    #[test]
    fn uri_helpers_build_the_same_strings_and_reject_bad_paths() {
        use crate::types::{actor_uri, checked_path_uri, path_uri, record_uri};

        let did = "did:plc:abc";
        let uri = "at://did:plc:abc/app.bsky.feed.post/3kabc";
        assert_eq!(
            record_uri(did, "app.bsky.feed.post", "3kabc")
                .unwrap()
                .to_string(),
            uri
        );
        assert_eq!(path_uri(did, "app.bsky.feed.post/3kabc").to_string(), uri);
        assert_eq!(
            checked_path_uri(did, "app.bsky.feed.post/3kabc")
                .unwrap()
                .to_string(),
            uri
        );
        assert_eq!(actor_uri(did), "at://did:plc:abc");
        assert!(checked_path_uri(did, "no-slash").is_none());
        assert!(checked_path_uri(did, "app.bsky.feed.post/bad key").is_none());
        assert!(record_uri(did, "app.bsky.feed.post", "bad key").is_err());
    }

    #[test]
    fn tables_for_covers_dependents_and_boilerplate() {
        use crate::indexer::tables::{COLLECTIONS, tables_for, uri_collection};

        assert_eq!(
            uri_collection("at://did:plc:abc/app.bsky.feed.post/3kabc").as_deref(),
            Some("app.bsky.feed.post")
        );
        assert_eq!(uri_collection("not a uri"), None);
        assert_eq!(uri_collection("at://did:plc:abc"), None);

        let post = tables_for("app.bsky.feed.post").unwrap();
        assert_eq!(post.own.name, "post");
        let names: Vec<&str> = post.all().map(|table| table.name).collect();
        assert_eq!(
            names,
            [
                "post",
                "feed_item",
                "quote",
                "post_embed_image",
                "post_embed_video"
            ]
        );
        assert_eq!(post.dependents[2].uri_column, "\"postUri\"");
        assert!(tables_for("com.example.custom").is_none());

        let mut boilerplate: Vec<&str> = COLLECTIONS
            .iter()
            .map(|tables| tables.collection)
            .filter(|collection| crate::config::boilerplate_collection(collection))
            .collect();
        boilerplate.sort_unstable();
        assert_eq!(
            boilerplate,
            [
                "app.bsky.feed.like",
                "app.bsky.feed.repost",
                "app.bsky.graph.block",
                "app.bsky.graph.follow"
            ]
        );
    }

    #[tokio::test]
    async fn an_export_older_than_the_indexed_rev_is_behind() {
        use crate::reconcile::prune::export_is_behind;

        let pool = setup_test_pool();
        let did = "did:plc:prunebehind";
        let client = pool.get().await.unwrap();
        client
            .execute(
                "DELETE FROM wintermute.did_progress WHERE did = $1",
                &[&did],
            )
            .await
            .unwrap();
        assert!(!export_is_behind(&pool, did, "3b").await.unwrap());

        crate::reconcile::record_progress(&client, &[(did.to_owned(), "3b".to_owned())])
            .await
            .unwrap();
        assert!(export_is_behind(&pool, did, "3a").await.unwrap());
        assert!(!export_is_behind(&pool, did, "3b").await.unwrap());
        assert!(!export_is_behind(&pool, did, "3c").await.unwrap());
        client
            .execute(
                "DELETE FROM wintermute.did_progress WHERE did = $1",
                &[&did],
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn prune_reports_what_a_fenced_actor_keeps() {
        use crate::reconcile::prune::Pruned;
        use serde_json::json;

        let pool = setup_test_pool();
        let did = "did:plc:prunefenced";
        prune_reset(&pool, did).await;

        let job = prune_seed(
            did,
            "app.bsky.graph.follow",
            "held",
            json!({"subject": "did:plc:prunesubject", "createdAt": PRUNE_OLD}),
            PRUNE_OLD,
            "3a",
        );
        IndexerManager::process_job(&pool, &job, true)
            .await
            .unwrap();
        let client = pool.get().await.unwrap();
        client
            .execute(
                "INSERT INTO wintermute.reconcile_fence (did, workflow_id) VALUES ($1, 'prune-test')",
                &[&did],
            )
            .await
            .unwrap();

        let pruned = prune_run(&pool, did, &std::collections::HashSet::new(), "3b").await;
        assert_eq!(
            pruned,
            Pruned {
                absent: 1,
                remaining: 1,
                ..Pruned::default()
            }
        );
        prune_reset(&pool, did).await;
    }

    mod calendar_tests {
        use super::{cleanup_test_data, setup_test_pool};
        use crate::indexer::IndexerManager;
        use crate::types::{IndexJob, WriteAction};
        use chrono::{DateTime, TimeDelta, Utc};
        use serde_json::json;

        const HOST: &str = "did:plc:wintermute-test-cal-host";
        const ANA: &str = "did:plc:wintermute-test-cal-ana";
        const BEN: &str = "did:plc:wintermute-test-cal-ben";
        const CAL: &str = "did:plc:wintermute-test-cal-cal";
        const EVENT: &str = "community.lexicon.calendar.event";
        const RSVP: &str = "community.lexicon.calendar.rsvp";
        const GOING: &str = "community.lexicon.calendar.rsvp#going";
        const NOTGOING: &str = "community.lexicon.calendar.rsvp#notgoing";
        const INTERESTED: &str = "community.lexicon.calendar.rsvp#interested";
        const CANCELLED: &str = "community.lexicon.calendar.event#cancelled";
        static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        fn now() -> DateTime<Utc> {
            DateTime::parse_from_rfc3339("2026-09-26T12:00:00.000Z")
                .unwrap()
                .with_timezone(&Utc)
        }

        fn indexed_at() -> String {
            now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        }

        fn tid(hours_ago: i64, clock: u64) -> String {
            crate::indexer::calendar::tests::tid_at(now() - TimeDelta::hours(hours_ago), clock)
        }

        fn event_record(status: Option<&str>) -> serde_json::Value {
            let mut record = json!({
                "$type": EVENT,
                "name": "Block party",
                "startsAt": "2026-10-01T19:00:00-04:00",
                "createdAt": "2026-09-20T00:00:00.000Z",
            });
            if let Some(status) = status {
                record["status"] = json!(status);
            }
            record
        }

        fn rsvp_record(event_uri: &str, status: &str) -> serde_json::Value {
            json!({
                "$type": RSVP,
                "subject": {"uri": event_uri, "cid": "bafyevent"},
                "status": status,
            })
        }

        fn job(
            did: &str,
            collection: &str,
            rkey: &str,
            action: WriteAction,
            rev: &str,
            record: Option<serde_json::Value>,
        ) -> IndexJob {
            IndexJob {
                uri: format!("at://{did}/{collection}/{rkey}"),
                cid: format!("bafy{rev}"),
                action,
                record,
                indexed_at: indexed_at(),
                rev: rev.to_owned(),
                provenance: None,
            }
        }

        async fn cleanup(pool: &deadpool_postgres::Pool) {
            for did in [HOST, ANA, BEN, CAL] {
                cleanup_test_data(pool, did).await;
            }
        }

        async fn rsvp_row(
            pool: &deadpool_postgres::Pool,
            creator: &str,
        ) -> Vec<(String, String, String)> {
            let client = pool.get().await.unwrap();
            client
                .query(
                    "SELECT uri, subject, status FROM calendar_rsvp WHERE creator = $1",
                    &[&creator],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| (row.get(0), row.get(1), row.get(2)))
                .collect()
        }

        async fn notifications(
            pool: &deadpool_postgres::Pool,
            reason: &str,
        ) -> Vec<(String, String)> {
            let client = pool.get().await.unwrap();
            let mut rows: Vec<(String, String)> = client
                .query(
                    "SELECT did, author FROM notification WHERE reason = $1 AND (did = ANY($2) OR author = ANY($2))",
                    &[&reason, &vec![HOST, ANA, BEN, CAL]],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect();
            rows.sort();
            rows
        }

        #[tokio::test]
        async fn event_rows_follow_create_update_delete() {
            let _serial = SERIAL.lock().await;
            let pool = setup_test_pool();
            cleanup(&pool).await;
            let rkey = tid(1, 0);

            let create = job(
                HOST,
                EVENT,
                &rkey,
                WriteAction::Create,
                "3a",
                Some(event_record(None)),
            );
            IndexerManager::process_job(&pool, &create, false)
                .await
                .unwrap();
            let client = pool.get().await.unwrap();
            let row = client
                .query_one(
                    "SELECT \"startsAt\", status FROM calendar_event WHERE creator = $1",
                    &[&HOST],
                )
                .await
                .unwrap();
            assert_eq!(
                row.get::<_, Option<String>>(0).as_deref(),
                Some("2026-10-01T23:00:00.000Z")
            );
            assert_eq!(row.get::<_, Option<String>>(1), None);

            let mut bad_time = event_record(Some("community.lexicon.calendar.event#scheduled"));
            bad_time["startsAt"] = json!("soon");
            let update = job(
                HOST,
                EVENT,
                &rkey,
                WriteAction::Update,
                "3b",
                Some(bad_time),
            );
            IndexerManager::process_job(&pool, &update, false)
                .await
                .unwrap();
            let row = client
                .query_one(
                    "SELECT \"startsAt\", status FROM calendar_event WHERE creator = $1",
                    &[&HOST],
                )
                .await
                .unwrap();
            assert_eq!(row.get::<_, Option<String>>(0), None);
            assert_eq!(
                row.get::<_, Option<String>>(1).as_deref(),
                Some("community.lexicon.calendar.event#scheduled")
            );

            let delete = job(HOST, EVENT, &rkey, WriteAction::Delete, "3c", None);
            IndexerManager::process_job(&pool, &delete, false)
                .await
                .unwrap();
            let count: i64 = client
                .query_one(
                    "SELECT count(*) FROM calendar_event WHERE creator = $1",
                    &[&HOST],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(count, 0);
            cleanup(&pool).await;
        }

        #[tokio::test]
        async fn latest_rsvp_write_wins_and_subject_changes_move_the_row() {
            let _serial = SERIAL.lock().await;
            let pool = setup_test_pool();
            cleanup(&pool).await;
            let event_a = format!("at://{HOST}/{EVENT}/{}", tid(48, 1));
            let event_b = format!("at://{HOST}/{EVENT}/{}", tid(48, 2));
            let older = tid(5, 0);
            let newer = tid(2, 0);
            let older_uri = format!("at://{ANA}/{RSVP}/{older}");
            let newer_uri = format!("at://{ANA}/{RSVP}/{newer}");

            let write = |rkey: &str, action, rev: &str, subject: &str, status: &str| {
                job(
                    ANA,
                    RSVP,
                    rkey,
                    action,
                    rev,
                    Some(rsvp_record(subject, status)),
                )
            };
            for rsvp in [
                write(&older, WriteAction::Create, "3a", &event_a, GOING),
                write(&newer, WriteAction::Create, "3b", &event_a, INTERESTED),
            ] {
                IndexerManager::process_job(&pool, &rsvp, false)
                    .await
                    .unwrap();
            }
            assert_eq!(
                rsvp_row(&pool, ANA).await,
                vec![(newer_uri, event_a.clone(), INTERESTED.to_owned())]
            );

            let edit_older = write(&older, WriteAction::Update, "3c", &event_a, NOTGOING);
            IndexerManager::process_job(&pool, &edit_older, false)
                .await
                .unwrap();
            assert_eq!(
                rsvp_row(&pool, ANA).await,
                vec![(older_uri.clone(), event_a.clone(), NOTGOING.to_owned())]
            );

            let moved = write(&older, WriteAction::Update, "3d", &event_b, GOING);
            IndexerManager::process_job(&pool, &moved, false)
                .await
                .unwrap();
            assert_eq!(
                rsvp_row(&pool, ANA).await,
                vec![(older_uri, event_b, GOING.to_owned())]
            );

            let delete = job(ANA, RSVP, &older, WriteAction::Delete, "3e", None);
            IndexerManager::process_job(&pool, &delete, false)
                .await
                .unwrap();
            assert_eq!(rsvp_row(&pool, ANA).await, vec![]);

            let not_an_event = rsvp_record(&format!("at://{HOST}/app.bsky.feed.post/abc"), GOING);
            IndexerManager::process_job(
                &pool,
                &job(
                    ANA,
                    RSVP,
                    &tid(1, 3),
                    WriteAction::Create,
                    "3e",
                    Some(not_an_event),
                ),
                false,
            )
            .await
            .unwrap();
            let mut missing_status = rsvp_record(&event_a, GOING);
            missing_status.as_object_mut().unwrap().remove("status");
            IndexerManager::process_job(
                &pool,
                &job(
                    ANA,
                    RSVP,
                    &tid(1, 4),
                    WriteAction::Create,
                    "3f",
                    Some(missing_status),
                ),
                false,
            )
            .await
            .unwrap();
            IndexerManager::process_job(
                &pool,
                &job(
                    ANA,
                    RSVP,
                    &tid(1, 5),
                    WriteAction::Create,
                    "3g",
                    Some(json!({"subject": "nope", "status": GOING})),
                ),
                false,
            )
            .await
            .unwrap();
            IndexerManager::process_job(
                &pool,
                &job(
                    ANA,
                    RSVP,
                    &tid(1, 6),
                    WriteAction::Create,
                    "3h",
                    Some(json!({"subject": {"uri": "not a uri"}, "status": GOING})),
                ),
                false,
            )
            .await
            .unwrap();
            assert_eq!(rsvp_row(&pool, ANA).await, vec![]);
            cleanup(&pool).await;
        }

        #[tokio::test]
        async fn rsvps_strip_nul_bytes_and_drop_when_updated_out_of_shape() {
            let _serial = SERIAL.lock().await;
            let pool = setup_test_pool();
            cleanup(&pool).await;
            let event = format!("at://{HOST}/{EVENT}/{}", tid(48, 1));
            let rkey = tid(1, 0);
            let nul_status = "community.lexicon.calendar.rsvp#go\u{0}ing";
            let create = job(
                ANA,
                RSVP,
                &rkey,
                WriteAction::Create,
                "3a",
                Some(rsvp_record(&event, nul_status)),
            );
            IndexerManager::process_job(&pool, &create, false)
                .await
                .unwrap();
            let uri = format!("at://{ANA}/{RSVP}/{rkey}");
            assert_eq!(
                rsvp_row(&pool, ANA).await,
                vec![(uri, event.clone(), GOING.to_owned())]
            );

            let mut no_status = rsvp_record(&event, GOING);
            no_status.as_object_mut().unwrap().remove("status");
            let update = job(ANA, RSVP, &rkey, WriteAction::Update, "3b", Some(no_status));
            IndexerManager::process_job(&pool, &update, false)
                .await
                .unwrap();
            assert_eq!(rsvp_row(&pool, ANA).await, vec![]);

            let recreate = job(
                ANA,
                RSVP,
                &rkey,
                WriteAction::Update,
                "3c",
                Some(rsvp_record(&event, GOING)),
            );
            IndexerManager::process_job(&pool, &recreate, false)
                .await
                .unwrap();
            assert_eq!(rsvp_row(&pool, ANA).await.len(), 1);
            let post_subject =
                rsvp_record(&format!("at://{HOST}/app.bsky.feed.post/3kpost"), GOING);
            let retarget = job(
                ANA,
                RSVP,
                &rkey,
                WriteAction::Update,
                "3d",
                Some(post_subject),
            );
            IndexerManager::process_job(&pool, &retarget, false)
                .await
                .unwrap();
            assert_eq!(rsvp_row(&pool, ANA).await, vec![]);

            let not_tid = job(
                CAL,
                RSVP,
                "self",
                WriteAction::Create,
                "3a",
                Some(rsvp_record(&event, GOING)),
            );
            IndexerManager::process_job(&pool, &not_tid, false)
                .await
                .unwrap();
            assert_eq!(rsvp_row(&pool, CAL).await.len(), 1);

            let mut nul_event = event_record(Some(CANCELLED));
            nul_event["status"] = json!("community.lexicon.calendar.event#cancel\u{0}led");
            let event_job = job(
                HOST,
                EVENT,
                &tid(48, 3),
                WriteAction::Create,
                "3a",
                Some(nul_event),
            );
            IndexerManager::process_job(&pool, &event_job, false)
                .await
                .unwrap();
            let client = pool.get().await.unwrap();
            let status: Option<String> = client
                .query_one(
                    "SELECT status FROM calendar_event WHERE creator = $1",
                    &[&HOST],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(status.as_deref(), Some(CANCELLED));
            cleanup(&pool).await;
        }

        #[tokio::test]
        async fn batch_path_indexes_cancellations_and_deletes_without_notifying() {
            let _serial = SERIAL.lock().await;
            let pool = setup_test_pool();
            cleanup(&pool).await;
            let rkey = tid(48, 1);
            let event = format!("at://{HOST}/{EVENT}/{rkey}");
            let batch = |jobs: Vec<IndexJob>| {
                jobs.into_iter()
                    .enumerate()
                    .map(|(i, job)| (format!("k{i}-{}", job.uri).into_bytes(), job))
                    .collect::<Vec<_>>()
            };
            let setup = batch(vec![
                job(
                    HOST,
                    EVENT,
                    &rkey,
                    WriteAction::Create,
                    "3a",
                    Some(event_record(None)),
                ),
                job(
                    ANA,
                    RSVP,
                    &tid(40, 0),
                    WriteAction::Create,
                    "3a",
                    Some(rsvp_record(&event, GOING)),
                ),
                job(
                    BEN,
                    RSVP,
                    &tid(40, 1),
                    WriteAction::Create,
                    "3a",
                    Some(rsvp_record(
                        &event,
                        "community.lexicon.calendar.rsvp#interested",
                    )),
                ),
                job(
                    CAL,
                    RSVP,
                    &tid(40, 2),
                    WriteAction::Create,
                    "3a",
                    Some(rsvp_record(&event, NOTGOING)),
                ),
                job(
                    HOST,
                    RSVP,
                    &tid(40, 3),
                    WriteAction::Create,
                    "3b",
                    Some(rsvp_record(&event, GOING)),
                ),
            ]);
            let (results, failed) =
                IndexerManager::process_jobs_batch(&pool, &setup, false, false).await;
            assert!(!failed);
            assert!(results.iter().all(|(_, r)| r.is_ok()), "{results:?}");

            for rev in ["3c", "3d"] {
                let cancel = batch(vec![job(
                    HOST,
                    EVENT,
                    &rkey,
                    WriteAction::Update,
                    rev,
                    Some(event_record(Some(CANCELLED))),
                )]);
                let (results, failed) =
                    IndexerManager::process_jobs_batch(&pool, &cancel, false, false).await;
                assert!(!failed);
                assert!(results.iter().all(|(_, r)| r.is_ok()), "{results:?}");
            }
            let cancelled: Option<String> = pool
                .get()
                .await
                .unwrap()
                .query_one(
                    "SELECT status FROM calendar_event WHERE uri = $1",
                    &[&event],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(cancelled.as_deref(), Some(CANCELLED));

            let born_cancelled = batch(vec![job(
                HOST,
                EVENT,
                &tid(48, 2),
                WriteAction::Create,
                "3e",
                Some(event_record(Some(CANCELLED))),
            )]);
            IndexerManager::process_jobs_batch(&pool, &born_cancelled, false, false).await;
            assert_eq!(notifications(&pool, "event-cancelled").await, vec![]);
            assert_eq!(notifications(&pool, "event-rsvp").await, vec![]);

            let deletes = batch(vec![
                job(HOST, EVENT, &rkey, WriteAction::Delete, "3f", None),
                job(ANA, RSVP, &tid(40, 0), WriteAction::Delete, "3b", None),
            ]);
            let (results, failed) =
                IndexerManager::process_jobs_batch(&pool, &deletes, false, false).await;
            assert!(!failed);
            assert!(results.iter().all(|(_, r)| r.is_ok()), "{results:?}");
            let client = pool.get().await.unwrap();
            let events: i64 = client
                .query_one(
                    "SELECT count(*) FROM calendar_event WHERE uri = $1",
                    &[&event],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(events, 0);
            assert_eq!(rsvp_row(&pool, ANA).await, vec![]);
            assert_eq!(rsvp_row(&pool, BEN).await.len(), 1);
            cleanup(&pool).await;
        }
    }

    #[tokio::test]
    async fn subscribed_post_notifications_fan_out_to_activity_subscribers() {
        use crate::types::{IndexJob, WriteAction};

        let pool = setup_test_pool();
        let author = "did:plc:wintermute-test-subpost-author";
        let posts_only = "did:plc:wintermute-test-subpost-posts";
        let with_replies = "did:plc:wintermute-test-subpost-replies";
        let non_follower = "did:plc:wintermute-test-subpost-nonfollower";
        let dids = [author, posts_only, with_replies, non_follower];
        let client = pool.get().await.unwrap();
        let cleanup = || async {
            for did in dids {
                cleanup_test_data(&pool, did).await;
            }
            client
                .execute(
                    "DELETE FROM activity_subscription WHERE \"subjectDid\" = $1",
                    &[&author],
                )
                .await
                .unwrap();
        };
        cleanup().await;

        for (creator, key, reply) in [
            (posts_only, "k1", false),
            (with_replies, "k2", true),
            (non_follower, "k3", true),
        ] {
            client
                .execute(
                    "INSERT INTO activity_subscription (creator, \"subjectDid\", key, \"indexedAt\", post, reply) \
                     VALUES ($1, $2, $3, '2026-01-01T00:00:00Z', true, $4)",
                    &[&creator, &author, &key, &reply],
                )
                .await
                .unwrap();
        }
        let follow = |creator: &'static str, subject: &'static str| {
            let client = &client;
            async move {
                client
                    .execute(
                        "INSERT INTO follow (uri, cid, creator, \"subjectDid\", \"createdAt\", \"indexedAt\") \
                         VALUES ($1, 'bafyfollow', $2, $3, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                        &[
                            &format!("at://{creator}/app.bsky.graph.follow/{}", subject.len()),
                            &creator,
                            &subject,
                        ],
                    )
                    .await
                    .unwrap();
            }
        };
        follow(posts_only, author).await;
        follow(with_replies, author).await;
        follow(author, with_replies).await;
        let declare = |allow: &'static str| {
            let client = &client;
            async move {
                client
                    .execute(
                        "INSERT INTO record (uri, cid, did, json, \"indexedAt\") VALUES ($1, 'bafydecl', $2, $3, '2026-01-01T00:00:00Z') \
                         ON CONFLICT (uri) DO UPDATE SET json = EXCLUDED.json",
                        &[
                            &format!("at://{author}/app.bsky.notification.declaration/self"),
                            &author,
                            &format!(r#"{{"$type":"app.bsky.notification.declaration","allowSubscriptions":"{allow}"}}"#),
                        ],
                    )
                    .await
                    .unwrap();
            }
        };

        let now = chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        let stale = (chrono::Utc::now() - chrono::Duration::days(2))
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        let cid = "bafyreihhl5mpvjkrhnnagen2fomozzhnhhdq2jr6cego2nzbvmwewv5rd4".to_owned();
        let uri = |rkey: &str| format!("at://{author}/app.bsky.feed.post/{rkey}");
        let job = |rkey: &str, ts: &str, reply_to: Option<&str>| {
            let mut record = serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "subscribed",
                "createdAt": ts,
            });
            if let Some(parent) = reply_to {
                record["reply"] = serde_json::json!({
                    "root": {"uri": parent, "cid": cid},
                    "parent": {"uri": parent, "cid": cid},
                });
            }
            IndexJob {
                uri: uri(rkey),
                cid: cid.clone(),
                action: WriteAction::Create,
                record: Some(record),
                indexed_at: ts.to_owned(),
                rev: "3a".to_owned(),
                provenance: None,
            }
        };
        let recipients = |rkey: &str| {
            let record_uri = uri(rkey);
            let client = &client;
            async move {
                client
                    .query(
                        "SELECT did FROM notification \
                         WHERE \"recordUri\" = $1 AND reason = 'subscribed-post' ORDER BY did",
                        &[&record_uri],
                    )
                    .await
                    .unwrap()
                    .iter()
                    .map(|r| r.get::<_, String>(0))
                    .collect::<Vec<_>>()
            }
        };

        let top = uri("top");
        let batch = vec![
            (b"k1".to_vec(), job("top", &now, None)),
            (b"k2".to_vec(), job("reply", &now, Some(&top))),
            (b"k3".to_vec(), job("old", &stale, None)),
        ];
        for _ in 0..2 {
            let (results, batch_failed) =
                IndexerManager::process_jobs_batch(&pool, &batch, false, false).await;
            assert!(!batch_failed);
            assert!(results.iter().all(|(_, r)| r.is_ok()));
        }
        assert_eq!(recipients("top").await, vec![posts_only, with_replies]);
        assert_eq!(recipients("reply").await, vec![with_replies]);
        assert_eq!(recipients("old").await, Vec::<String>::new());

        IndexerManager::process_job(&pool, &job("single", &now, None), false)
            .await
            .unwrap();
        IndexerManager::process_job(&pool, &job("single-reply", &now, Some(&top)), false)
            .await
            .unwrap();
        assert_eq!(recipients("single").await, vec![posts_only, with_replies]);
        assert_eq!(recipients("single-reply").await, vec![with_replies]);

        declare("mutuals").await;
        IndexerManager::process_job(&pool, &job("mutuals", &now, None), false)
            .await
            .unwrap();
        assert_eq!(recipients("mutuals").await, vec![with_replies]);

        declare("none").await;
        IndexerManager::process_job(&pool, &job("none", &now, None), false)
            .await
            .unwrap();
        assert_eq!(recipients("none").await, Vec::<String>::new());

        cleanup().await;
    }
}
