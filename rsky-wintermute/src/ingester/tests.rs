#[cfg(test)]
mod ingester_tests {
    use crate::indexer::labels::{Limits, Stream};
    use crate::ingester::Message;
    use crate::ingester::labels::{
        connect_and_stream, follow, label_service, label_stream_url, store_stream, subscribe_labels,
    };
    use crate::ingester::{IngesterManager, ParseResult};
    use crate::storage::Storage;
    use crate::types::{CommitData, FirehoseEvent};
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;

    fn setup_test_storage() -> (Storage, TempDir) {
        let temp_dir = TempDir::with_prefix("ingester_test_").unwrap();
        let db_path = temp_dir.path().join("test_db");
        let storage = Storage::new(Some(db_path)).unwrap();
        (storage, temp_dir)
    }

    // Helper to create properly formatted test messages with header + body
    fn create_commit_message(
        seq: i64,
        repo: &str,
        time: &str,
        rev: &str,
        blocks: Vec<u8>,
        ops: Vec<(&str, &str, Option<&str>)>, // (action, path, cid)
    ) -> Vec<u8> {
        use chrono::{DateTime, Utc};
        use lexicon_cid::Cid;
        use rsky_lexicon::com::atproto::sync::{
            SubscribeReposCommit, SubscribeReposCommitOperation,
        };

        #[derive(serde::Serialize)]
        struct Header {
            t: String,
            op: u8,
        }

        let header = Header {
            t: "#commit".to_owned(),
            op: 1,
        };

        let commit = SubscribeReposCommit {
            seq,
            time: time.parse::<DateTime<Utc>>().unwrap(),
            rebase: false,
            too_big: false,
            repo: repo.to_owned(),
            commit: Cid::try_from("bafyreihzwnyumvubacqyflkxpsejegc6sxwkcaxv3iwm3lrn3x45gxkioa")
                .unwrap(),
            prev: None,
            rev: rev.to_owned(),
            since: None,
            blocks,
            ops: ops
                .into_iter()
                .map(|(action, path, cid)| SubscribeReposCommitOperation {
                    action: action.to_owned(),
                    path: path.to_owned(),
                    cid: cid.and_then(|c| Cid::try_from(c).ok()),
                    prev: None,
                })
                .collect(),
            blobs: vec![],
            prev_data: None,
        };

        let mut result = Vec::new();
        ciborium::ser::into_writer(&header, &mut result).unwrap();
        serde_ipld_dagcbor::to_writer(&mut result, &commit).unwrap();
        result
    }

    #[test]
    fn test_parse_message_commit() {
        let msg_bytes = create_commit_message(
            12345,
            "did:plc:test123",
            "2024-01-01T00:00:00Z",
            "test-rev",
            vec![1, 2, 3, 4],
            vec![],
        );

        let result = IngesterManager::parse_message(&msg_bytes).unwrap();

        let ParseResult::Event(event) = result else {
            panic!("expected Event, got {result:?}");
        };
        assert_eq!(event.seq, 12345);
        assert_eq!(event.did, "did:plc:test123");
        assert_eq!(event.time, "2024-01-01T00:00:00+00:00");
        assert_eq!(event.kind, "commit");
        assert!(event.commit.is_some());

        let commit = event.commit.unwrap();
        assert_eq!(commit.rev, "test-rev");
        assert_eq!(commit.blocks, vec![1, 2, 3, 4]);
    }

    #[test]
    fn test_parse_message_with_operations() {
        let msg_bytes = create_commit_message(
            54321,
            "did:plc:user456",
            "2024-01-15T10:30:00Z",
            "rev-abc123",
            vec![],
            vec![
                (
                    "create",
                    "app.bsky.feed.post/abc123",
                    Some("bafyreihzwnyumvubacqyflkxpsejegc6sxwkcaxv3iwm3lrn3x45gxkioa"),
                ),
                ("update", "app.bsky.actor.profile/self", None),
                ("delete", "app.bsky.feed.like/xyz789", None),
            ],
        );

        let result = IngesterManager::parse_message(&msg_bytes).unwrap();
        let ParseResult::Event(event) = result else {
            panic!("expected Event");
        };

        assert_eq!(event.seq, 54321);
        assert!(event.commit.is_some());

        let commit = event.commit.unwrap();
        assert_eq!(commit.ops.len(), 3);

        // Verify create operation
        assert_eq!(commit.ops[0].action, "create");
        assert_eq!(commit.ops[0].path, "app.bsky.feed.post/abc123");
        assert!(commit.ops[0].cid.is_some());

        // Verify update operation
        assert_eq!(commit.ops[1].action, "update");
        assert_eq!(commit.ops[1].path, "app.bsky.actor.profile/self");

        // Verify delete operation
        assert_eq!(commit.ops[2].action, "delete");
        assert_eq!(commit.ops[2].path, "app.bsky.feed.like/xyz789");
    }

    #[test]
    fn test_parse_message_non_commit() {
        #[derive(serde::Serialize)]
        struct Header {
            t: String,
            op: u8,
        }

        let header = Header {
            t: "#info".to_owned(),
            op: 1,
        };

        let mut msg_bytes = Vec::new();
        ciborium::ser::into_writer(&header, &mut msg_bytes).unwrap();

        let result = IngesterManager::parse_message(&msg_bytes).unwrap();
        assert!(matches!(result, ParseResult::Skip));
    }

    #[test]
    fn test_parse_message_outdated_cursor() {
        #[derive(serde::Serialize)]
        struct Header {
            t: String,
            op: u8,
        }

        #[derive(serde::Serialize)]
        struct InfoBody {
            name: String,
            message: Option<String>,
        }

        let header = Header {
            t: "#info".to_owned(),
            op: 1,
        };

        let body = InfoBody {
            name: "OutdatedCursor".to_owned(),
            message: Some("cursor too old".to_owned()),
        };

        let mut msg_bytes = Vec::new();
        ciborium::ser::into_writer(&header, &mut msg_bytes).unwrap();
        serde_ipld_dagcbor::to_writer(&mut msg_bytes, &body).unwrap();

        let result = IngesterManager::parse_message(&msg_bytes).unwrap();
        assert!(matches!(result, ParseResult::OutdatedCursor));
    }

    #[test]
    fn test_parse_message_future_cursor() {
        #[derive(serde::Serialize)]
        struct Header {
            t: String,
            op: u8,
        }

        #[derive(serde::Serialize)]
        struct ErrorBody {
            name: String,
            message: Option<String>,
        }

        let header = Header {
            t: "#error".to_owned(),
            op: 1,
        };

        let body = ErrorBody {
            name: "FutureCursor".to_owned(),
            message: Some("cursor is in the future".to_owned()),
        };

        let mut msg_bytes = Vec::new();
        ciborium::ser::into_writer(&header, &mut msg_bytes).unwrap();
        serde_ipld_dagcbor::to_writer(&mut msg_bytes, &body).unwrap();

        let result = IngesterManager::parse_message(&msg_bytes).unwrap();
        assert!(matches!(result, ParseResult::FutureCursor));
    }

    #[test]
    fn test_parse_message_empty_blocks() {
        let msg_bytes = create_commit_message(
            12345,
            "did:plc:test123",
            "2024-01-01T00:00:00Z",
            "test-rev",
            vec![], // Empty blocks
            vec![],
        );

        let result = IngesterManager::parse_message(&msg_bytes).unwrap();
        let ParseResult::Event(event) = result else {
            panic!("expected Event");
        };
        let commit = event.commit.unwrap();
        assert!(commit.blocks.is_empty());
    }

    #[test]
    fn test_parse_message_invalid_cbor() {
        let invalid_bytes = vec![0xFF, 0xFE, 0xFD, 0xFC];
        let result = IngesterManager::parse_message(&invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_firehose_event_storage_roundtrip() {
        let (storage, _dir) = setup_test_storage();

        let event = FirehoseEvent {
            seq: 99999,
            did: "did:plc:roundtrip".to_owned(),
            time: "2024-01-01T12:00:00Z".to_owned(),
            kind: "commit".to_owned(),
            commit: Some(CommitData {
                rev: "test-rev-123".to_owned(),
                ops: vec![],
                blocks: vec![10, 20, 30],
                cid: None,
            }),
            identity: None,
            account: None,
        };

        storage.write_firehose_event(event.seq, &event).unwrap();

        let retrieved = storage.read_firehose_event(99999).unwrap();
        assert!(retrieved.is_some());

        let retrieved_event = retrieved.unwrap();
        assert_eq!(retrieved_event.seq, event.seq);
        assert_eq!(retrieved_event.did, event.did);
        assert_eq!(retrieved_event.time, event.time);
        assert_eq!(retrieved_event.kind, event.kind);

        let retrieved_commit = retrieved_event.commit.unwrap();
        let original_commit = event.commit.unwrap();
        assert_eq!(retrieved_commit.rev, original_commit.rev);
        assert_eq!(retrieved_commit.blocks, original_commit.blocks);
    }

    #[test]
    fn test_cursor_management() {
        let (storage, _dir) = setup_test_storage();

        let cursor_key = "firehose:test-relay";

        assert!(storage.get_cursor(cursor_key).unwrap().is_none());

        storage.set_cursor(cursor_key, 1000).unwrap();
        assert_eq!(storage.get_cursor(cursor_key).unwrap(), Some(1000));

        storage.set_cursor(cursor_key, 2500).unwrap();
        assert_eq!(storage.get_cursor(cursor_key).unwrap(), Some(2500));

        storage.set_cursor(cursor_key, 0).unwrap();
        assert_eq!(storage.get_cursor(cursor_key).unwrap(), Some(0));
    }

    #[test]
    fn test_multiple_cursors() {
        let (storage, _dir) = setup_test_storage();

        storage.set_cursor("firehose:relay1", 100).unwrap();
        storage.set_cursor("firehose:relay2", 200).unwrap();
        storage.set_cursor("backfill_enum:relay1", 300).unwrap();

        assert_eq!(storage.get_cursor("firehose:relay1").unwrap(), Some(100));
        assert_eq!(storage.get_cursor("firehose:relay2").unwrap(), Some(200));
        assert_eq!(
            storage.get_cursor("backfill_enum:relay1").unwrap(),
            Some(300)
        );
    }

    #[test]
    fn test_ingester_manager_creation() {
        let (storage, _dir) = setup_test_storage();

        let relay_hosts = vec!["https://relay.example.com".to_owned()];
        let labeler_hosts = vec!["https://labeler.example.com".to_owned()];
        let database_url = "postgresql://test:test@localhost/test".to_owned();

        let manager =
            IngesterManager::new(relay_hosts, labeler_hosts, Arc::new(storage), database_url);

        assert!(manager.is_ok());
    }

    #[test]
    fn test_parse_message_with_large_seq() {
        let msg_bytes = create_commit_message(
            9_999_999_999,
            "did:plc:large-seq",
            "2024-12-31T23:59:59Z",
            "large-rev",
            vec![],
            vec![],
        );

        let result = IngesterManager::parse_message(&msg_bytes).unwrap();
        let ParseResult::Event(event) = result else {
            panic!("expected Event");
        };
        assert_eq!(event.seq, 9_999_999_999);
    }

    #[test]
    fn test_parse_message_with_large_blocks() {
        let large_blocks = vec![0u8; 1024 * 100]; // 100KB

        let msg_bytes = create_commit_message(
            123,
            "did:plc:large-blocks",
            "2024-01-01T00:00:00Z",
            "test-rev",
            large_blocks.clone(),
            vec![],
        );

        let result = IngesterManager::parse_message(&msg_bytes).unwrap();
        let ParseResult::Event(event) = result else {
            panic!("expected Event");
        };
        let commit = event.commit.unwrap();
        assert_eq!(commit.blocks.len(), large_blocks.len());
    }

    #[test]
    fn test_firehose_event_persistence() {
        let (storage, _dir) = setup_test_storage();

        let events = vec![
            FirehoseEvent {
                seq: 1,
                did: "did:plc:user1".to_owned(),
                time: "2024-01-01T00:00:00Z".to_owned(),
                kind: "commit".to_owned(),
                commit: Some(CommitData {
                    rev: "rev1".to_owned(),
                    ops: vec![],
                    blocks: vec![],
                    cid: None,
                }),
                identity: None,
                account: None,
            },
            FirehoseEvent {
                seq: 2,
                did: "did:plc:user2".to_owned(),
                time: "2024-01-01T00:00:01Z".to_owned(),
                kind: "commit".to_owned(),
                commit: Some(CommitData {
                    rev: "rev2".to_owned(),
                    ops: vec![],
                    blocks: vec![],
                    cid: None,
                }),
                identity: None,
                account: None,
            },
            FirehoseEvent {
                seq: 3,
                did: "did:plc:user3".to_owned(),
                time: "2024-01-01T00:00:02Z".to_owned(),
                kind: "commit".to_owned(),
                commit: Some(CommitData {
                    rev: "rev3".to_owned(),
                    ops: vec![],
                    blocks: vec![],
                    cid: None,
                }),
                identity: None,
                account: None,
            },
        ];

        for event in &events {
            storage.write_firehose_event(event.seq, event).unwrap();
        }

        for event in &events {
            let retrieved = storage.read_firehose_event(event.seq).unwrap();
            assert!(retrieved.is_some());
            let retrieved_event = retrieved.unwrap();
            assert_eq!(retrieved_event.seq, event.seq);
            assert_eq!(retrieved_event.did, event.did);
        }
    }

    #[test]
    fn test_cursor_for_different_relays() {
        let (storage, _dir) = setup_test_storage();

        let relay1 = "https://relay1.bsky.network";
        let relay2 = "https://relay2.bsky.network";

        let cursor1_key = format!("firehose:{relay1}");
        let cursor2_key = format!("firehose:{relay2}");

        storage.set_cursor(&cursor1_key, 5000).unwrap();
        storage.set_cursor(&cursor2_key, 3000).unwrap();

        assert_eq!(storage.get_cursor(&cursor1_key).unwrap(), Some(5000));
        assert_eq!(storage.get_cursor(&cursor2_key).unwrap(), Some(3000));

        storage.set_cursor(&cursor1_key, 5100).unwrap();

        assert_eq!(storage.get_cursor(&cursor1_key).unwrap(), Some(5100));
        assert_eq!(storage.get_cursor(&cursor2_key).unwrap(), Some(3000));
    }

    // =============================================================================
    // LABELS TESTS
    // =============================================================================

    // Helper to create properly formatted label messages with header + body
    fn create_label_message(
        seq: i64,
        labels: Vec<(&str, &str, &str, &str)>, // (src, uri, val, cts)
    ) -> Vec<u8> {
        create_label_message_with_neg(
            seq,
            labels
                .into_iter()
                .map(|(src, uri, val, cts)| (src, uri, val, cts, false))
                .collect(),
        )
    }

    fn create_label_message_with_neg(
        seq: i64,
        labels: Vec<(&str, &str, &str, &str, bool)>, // (src, uri, val, cts, neg)
    ) -> Vec<u8> {
        #[derive(serde::Serialize)]
        struct Header {
            t: String,
            op: u8,
        }

        #[derive(serde::Serialize)]
        struct RawLabel {
            src: String,
            uri: String,
            val: String,
            cts: String,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            neg: bool,
        }

        #[derive(serde::Serialize)]
        struct SubscribeLabels {
            seq: i64,
            labels: Vec<RawLabel>,
        }

        let header = Header {
            t: "#labels".to_owned(),
            op: 1,
        };

        let body = SubscribeLabels {
            seq,
            labels: labels
                .into_iter()
                .map(|(src, uri, val, cts, neg)| RawLabel {
                    src: src.to_owned(),
                    uri: uri.to_owned(),
                    val: val.to_owned(),
                    cts: cts.to_owned(),
                    neg,
                })
                .collect(),
        };

        let mut result = Vec::new();
        ciborium::ser::into_writer(&header, &mut result).unwrap();
        serde_ipld_dagcbor::to_writer(&mut result, &body).unwrap();
        result
    }

    #[test]
    fn test_parse_label_message_valid() {
        let msg_bytes = create_label_message(
            12345,
            vec![(
                "did:plc:labeler123",
                "at://did:plc:user456/app.bsky.feed.post/abc123",
                "spam",
                "2025-01-20T10:30:00Z",
            )],
        );

        let result = crate::ingester::labels::parse_label_message(&msg_bytes).unwrap();

        assert!(result.is_some());
        let label_event = result.unwrap();
        assert_eq!(label_event.seq, 12345);
        assert_eq!(label_event.labels.len(), 1);

        let label = &label_event.labels[0];
        assert_eq!(label.src, "did:plc:labeler123");
        assert_eq!(label.uri, "at://did:plc:user456/app.bsky.feed.post/abc123");
        assert_eq!(label.val, "spam");
        assert_eq!(label.cts, "2025-01-20T10:30:00Z");
        assert!(!label.neg, "default neg should be false");
    }

    #[test]
    fn test_parse_label_message_with_negation() {
        let msg_bytes = create_label_message_with_neg(
            99999,
            vec![(
                "did:plc:ar7c4by46qjdydhdevvrndac",
                "did:plc:user123",
                "!takedown",
                "2025-11-27T06:20:00Z",
                true,
            )],
        );

        let result = crate::ingester::labels::parse_label_message(&msg_bytes).unwrap();
        assert!(result.is_some());
        let label_event = result.unwrap();
        assert_eq!(label_event.labels.len(), 1);

        let label = &label_event.labels[0];
        assert_eq!(label.src, "did:plc:ar7c4by46qjdydhdevvrndac");
        assert_eq!(label.uri, "did:plc:user123");
        assert_eq!(label.val, "!takedown");
        assert!(label.neg, "neg should be true for negation labels");
    }

    /// A pool over its own `label` and `sub_state`, where the label `broken`
    /// cannot be stored.
    async fn label_pool(schema: &str) -> deadpool_postgres::Pool {
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
        });
        let separator = if url.contains('?') { '&' } else { '?' };
        let url = format!("{url}{separator}options=-csearch_path%3D{schema}");
        let pool = crate::config::create_pg_pool(&url, crate::config::pg_pool_config(2)).unwrap();
        pool.get()
            .await
            .unwrap()
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}; \
                 CREATE TABLE label (src varchar, uri varchar, cid varchar, val varchar, \
                   neg boolean, cts varchar, exp varchar, PRIMARY KEY (src, uri, cid, val), \
                   CONSTRAINT storable CHECK (val <> 'broken')); \
                 CREATE TABLE sub_state (service text PRIMARY KEY, cursor bigint NOT NULL);"
            ))
            .await
            .unwrap();
        pool
    }

    async fn stream_labels(
        pool: &deadpool_postgres::Pool,
        messages: Vec<Result<Message, tokio_tungstenite::tungstenite::Error>>,
    ) -> Result<(), crate::types::WintermuteError> {
        let mut messages = futures::stream::iter(messages);
        let mut stream = claimed(pool, "labels:labeler").await;
        let limits = Limits::default();
        store_stream("labeler", &mut stream, &mut messages, &limits).await
    }

    /// The stream `service` once whoever had it is gone.
    async fn claimed(pool: &deadpool_postgres::Pool, service: &str) -> Stream {
        let claim = async {
            loop {
                let claim = Stream::claim(pool, service, &Limits::default()).await;
                if let Some(stream) = claim.unwrap() {
                    return stream;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), claim)
            .await
            .expect("the stream is still taken")
    }

    #[test]
    fn one_service_has_one_name_however_it_is_written() {
        for (name, spellings) in [
            (
                "labels:mod.example.com",
                &[
                    "mod.example.com",
                    "MOD.Example.com/",
                    "https://mod.example.com",
                    "https://mod.example.com/",
                    "http://mod.example.com",
                    "wss://mod.example.com:443/",
                    "mod.example.com.",
                    "https://mod.example.com./",
                ][..],
            ),
            (
                "labels:mod.example.com:8443",
                &[
                    "mod.example.com:8443",
                    "https://mod.example.com:8443/",
                    "mod.example.com.:8443",
                ],
            ),
            (
                "labels:ws://127.0.0.1:1",
                &["ws://127.0.0.1:1", "http://127.0.0.1:1/"],
            ),
            (
                "labels:127.0.0.1:1",
                &["127.0.0.1:1", "https://127.0.0.1:1"],
            ),
        ] {
            for host in spellings {
                let url = label_stream_url(host).unwrap();
                assert_eq!(label_service(&url), name, "{host}");
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(shutdown_flag)]
    async fn a_silent_label_stream_is_given_up() {
        let pool = label_pool("label_silent_test").await;
        let limits = Limits {
            silence: Duration::from_secs(1),
            ..Limits::default()
        };
        let ended = async |pongs: u32| {
            let pongs = futures::stream::unfold(0, move |sent| async move {
                if sent == pongs {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
                let pong = Ok::<_, tokio_tungstenite::tungstenite::Error>(Message::Pong(vec![]));
                Some((pong, sent + 1))
            });
            let mut stream = claimed(&pool, "labels:silent").await;
            let started = std::time::Instant::now();
            let mut pongs = Box::pin(pongs);
            let streamed = store_stream("silent", &mut stream, &mut pongs, &limits);
            let streamed = tokio::time::timeout(Duration::from_secs(10), streamed).await;
            let error = streamed.expect("silence has no limit").unwrap_err();
            assert!(error.to_string().contains("nothing heard"), "{error}");
            started.elapsed()
        };
        assert!(ended(0).await >= Duration::from_secs(1));
        assert!(ended(6).await >= Duration::from_millis(2500));
    }

    #[tokio::test]
    #[serial_test::serial(shutdown_flag)]
    async fn a_quiet_label_stream_uses_its_session() {
        let pool = label_pool("label_quiet_test").await;
        let limits = Limits {
            idle: Duration::ZERO,
            ..Limits::default()
        };
        let mut stream = claimed(&pool, "labels:quiet").await;
        let mut nothing = futures::stream::iter(Vec::<
            Result<Message, tokio_tungstenite::tungstenite::Error>,
        >::new());
        store_stream("quiet", &mut stream, &mut nothing, &limits)
            .await
            .unwrap();
        let query: String = pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT query FROM pg_locks JOIN pg_stat_activity USING (pid) \
                 WHERE locktype = 'advisory' AND classid = 3 \
                   AND objid::bigint = (hashtext('labels:quiet')::bigint & 4294967295)",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(query, "SELECT 1");
    }

    /// The session's own limit is long here, as it is to a subscriber the
    /// database no longer answers.
    #[tokio::test]
    #[serial_test::serial(shutdown_flag)]
    async fn a_label_write_without_an_answer_is_given_up() {
        let pool = label_pool("label_stuck_test").await;
        let mut blocker = pool.get().await.unwrap();
        let txn = blocker.transaction().await.unwrap();
        txn.batch_execute("LOCK TABLE sub_state IN EXCLUSIVE MODE")
            .await
            .unwrap();
        let limits = Limits {
            statement: Duration::from_millis(50),
            ..Limits::default()
        };
        let mut stream = claimed(&pool, "labels:stuck").await;
        let message = Message::Binary(create_label_message(1, vec![]));
        let mut messages =
            futures::stream::iter([Ok::<_, tokio_tungstenite::tungstenite::Error>(message)]);
        let streamed = store_stream("stuck", &mut stream, &mut messages, &limits);
        let streamed = tokio::time::timeout(Duration::from_secs(10), streamed).await;
        let error = streamed.expect("the write has no limit").unwrap_err();
        assert!(error.to_string().contains("storing labels"), "{error}");
        txn.commit().await.unwrap();
        drop(stream);
        assert_eq!(claimed(&pool, "labels:stuck").await.received(), 0);
    }

    #[test]
    fn only_a_loopback_address_streams_labels_unencrypted() {
        let path = "/xrpc/com.atproto.label.subscribeLabels";
        for (host, expected) in [
            ("labeler.example", "wss://labeler.example"),
            ("ws://labeler.example", "wss://labeler.example"),
            ("http://labeler.example:8080/", "wss://labeler.example:8080"),
            ("https://labeler.example", "wss://labeler.example"),
            ("http://10.0.0.1", "wss://10.0.0.1"),
            ("http://127.0.0.1.example", "wss://127.0.0.1.example"),
            ("http://[2001:db8::1]", "wss://[2001:db8::1]"),
            ("ws://localhost:1", "wss://localhost:1"),
            ("127.0.0.1:1", "wss://127.0.0.1:1"),
            ("ws://127.0.0.1:1", "ws://127.0.0.1:1"),
            ("http://[::1]:1", "ws://[::1]:1"),
        ] {
            let url = label_stream_url(host).unwrap();
            assert_eq!(url.as_str(), format!("{expected}{path}"), "{host}");
        }
        label_stream_url("ws://").unwrap_err();
    }

    /// The labels that apply, and the saved cursor.
    async fn stored_labels(pool: &deadpool_postgres::Pool) -> (Vec<String>, Option<i64>) {
        let client = pool.get().await.unwrap();
        let labels = client
            .query(
                "SELECT val FROM label WHERE NOT neg ORDER BY val COLLATE \"C\"",
                &[],
            )
            .await
            .unwrap();
        let cursor = client
            .query_opt(
                "SELECT cursor FROM sub_state WHERE service = 'labels:labeler'",
                &[],
            )
            .await
            .unwrap();
        (
            labels.into_iter().map(|row| row.get(0)).collect(),
            cursor.map(|row| row.get(0)),
        )
    }

    #[tokio::test]
    #[serial_test::serial(shutdown_flag)]
    async fn a_label_that_cannot_be_stored_stops_the_stream_at_its_cursor() {
        let label = |seq, val, neg| {
            let cts = "2025-01-20T10:30:00Z";
            Ok(Message::Binary(create_label_message_with_neg(
                seq,
                vec![("did:plc:labeler", "did:plc:subject", val, cts, neg)],
            )))
        };
        let pool = label_pool("label_stream_test").await;

        stream_labels(&pool, vec![label(1, "a", false), Ok(Message::Ping(vec![]))])
            .await
            .unwrap();
        assert_eq!(stored_labels(&pool).await, (vec!["a".to_owned()], Some(1)));

        let rest = || {
            vec![
                label(2, "broken", false),
                label(3, "!takedown", false),
                Ok(Message::Binary(b"unreadable".to_vec())),
                label(4, "a", true),
            ]
        };
        stream_labels(&pool, rest()).await.unwrap_err();
        assert_eq!(stored_labels(&pool).await, (vec!["a".to_owned()], Some(1)));

        pool.get()
            .await
            .unwrap()
            .batch_execute("ALTER TABLE label DROP CONSTRAINT storable")
            .await
            .unwrap();
        stream_labels(&pool, rest()).await.unwrap();
        let kept = vec!["!takedown".to_owned(), "broken".to_owned()];
        assert_eq!(stored_labels(&pool).await, (kept.clone(), Some(4)));

        // What arrived before the connection broke is kept.
        let broken = tokio_tungstenite::tungstenite::Error::ConnectionClosed;
        stream_labels(&pool, vec![label(5, "broken", true), Err(broken)])
            .await
            .unwrap_err();
        assert_eq!(
            stored_labels(&pool).await,
            (vec!["!takedown".to_owned()], Some(5))
        );

        crate::SHUTDOWN.store(true, std::sync::atomic::Ordering::Relaxed);
        let stopped = stream_labels(&pool, vec![label(6, "late", false)]).await;
        crate::SHUTDOWN.store(false, std::sync::atomic::Ordering::Relaxed);
        stopped.unwrap();
        assert_eq!(stored_labels(&pool).await.1, Some(5));
    }

    #[test]
    fn test_parse_label_message_multiple_labels() {
        let msg_bytes = create_label_message(
            67890,
            vec![
                (
                    "did:plc:labeler",
                    "at://did:plc:user/app.bsky.feed.post/1",
                    "spam",
                    "2025-01-20T10:00:00Z",
                ),
                (
                    "did:plc:labeler",
                    "at://did:plc:user/app.bsky.feed.post/2",
                    "nsfw",
                    "2025-01-20T10:01:00Z",
                ),
            ],
        );

        let result = crate::ingester::labels::parse_label_message(&msg_bytes).unwrap();

        assert!(result.is_some());
        let label_event = result.unwrap();
        assert_eq!(label_event.seq, 67890);
        assert_eq!(label_event.labels.len(), 2);

        assert_eq!(label_event.labels[0].val, "spam");
        assert_eq!(label_event.labels[1].val, "nsfw");
    }

    #[test]
    fn test_parse_label_message_non_labels() {
        // Create a message with wrong type (using ciborium directly)
        #[derive(serde::Serialize)]
        struct Header {
            t: String,
            op: u8,
        }

        let header = Header {
            t: "#info".to_owned(),
            op: 1,
        };

        let mut msg_bytes = Vec::new();
        ciborium::ser::into_writer(&header, &mut msg_bytes).unwrap();

        let result = crate::ingester::labels::parse_label_message(&msg_bytes).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_parse_label_message_empty_labels_array() {
        let msg_bytes = create_label_message(12345, vec![]);

        let result = crate::ingester::labels::parse_label_message(&msg_bytes).unwrap();
        assert!(result.is_some());
        let label_event = result.unwrap();
        assert_eq!(label_event.labels.len(), 0);
    }

    #[test]
    fn test_label_storage_roundtrip() {
        let (storage, _dir) = setup_test_storage();

        let label_event = crate::types::LabelEvent {
            seq: 54321,
            labels: vec![
                crate::types::Label {
                    src: "did:plc:labeler".to_owned(),
                    uri: "at://did:plc:user/app.bsky.feed.post/abc".to_owned(),
                    cid: None,
                    val: "spam".to_owned(),
                    neg: false,
                    cts: "2025-01-20T10:00:00Z".to_owned(),
                    exp: None,
                },
                crate::types::Label {
                    src: "did:plc:labeler".to_owned(),
                    uri: "at://did:plc:user/app.bsky.feed.post/def".to_owned(),
                    cid: None,
                    val: "nsfw".to_owned(),
                    neg: false,
                    cts: "2025-01-20T10:01:00Z".to_owned(),
                    exp: None,
                },
            ],
        };

        // Enqueue the label event
        storage.enqueue_label_live(&label_event).unwrap();

        // Check queue length increased
        assert!(storage.label_live_len().unwrap() > 0);

        // Dequeue the label event
        let dequeued = storage.dequeue_label_live().unwrap();
        assert!(dequeued.is_some());

        let (key, retrieved_event) = dequeued.unwrap();
        assert_eq!(retrieved_event.seq, label_event.seq);
        assert_eq!(retrieved_event.labels.len(), label_event.labels.len());
        assert_eq!(retrieved_event.labels[0].src, label_event.labels[0].src);
        assert_eq!(retrieved_event.labels[0].val, label_event.labels[0].val);

        // Remove from queue
        storage.remove_label_live(&key).unwrap();

        // Queue should be empty now
        let empty = storage.dequeue_label_live().unwrap();
        assert!(empty.is_none());
    }

    #[test]
    fn test_label_cursor_management() {
        let (storage, _dir) = setup_test_storage();

        let cursor_key = "labels:https://mod.bsky.app";

        // Initially no cursor
        assert!(storage.get_cursor(cursor_key).unwrap().is_none());

        // Set cursor
        storage.set_cursor(cursor_key, 10000).unwrap();
        assert_eq!(storage.get_cursor(cursor_key).unwrap(), Some(10000));

        // Update cursor
        storage.set_cursor(cursor_key, 20000).unwrap();
        assert_eq!(storage.get_cursor(cursor_key).unwrap(), Some(20000));
    }

    #[test]
    fn test_multiple_label_cursors() {
        let (storage, _dir) = setup_test_storage();

        storage
            .set_cursor("labels:https://mod.bsky.app", 1000)
            .unwrap();
        storage
            .set_cursor("labels:https://custom-labeler.example", 2000)
            .unwrap();

        assert_eq!(
            storage.get_cursor("labels:https://mod.bsky.app").unwrap(),
            Some(1000)
        );
        assert_eq!(
            storage
                .get_cursor("labels:https://custom-labeler.example")
                .unwrap(),
            Some(2000)
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_firehose_operation_parsing() {
        use futures::stream::StreamExt;
        use tokio::time::{Duration, timeout};
        use tokio_tungstenite::connect_async;
        use tokio_tungstenite::tungstenite::Message;

        // Initialize logging for debugging
        drop(tracing_subscriber::fmt().with_env_filter("info").try_init());

        // Connect to live firehose stream
        let url = "wss://bsky.network/xrpc/com.atproto.sync.subscribeRepos";
        tracing::info!("connecting to live firehose stream: {url}");

        let (ws_stream, _) = connect_async(url)
            .await
            .expect("failed to connect to bsky.network firehose");

        let (_write, mut read) = ws_stream.split();

        tracing::info!("listening to firehose for 5 seconds...");

        let mut total_messages = 0;
        let mut total_creates = 0;
        let mut total_updates = 0;
        let mut total_deletes = 0;
        let mut total_operations = 0;

        // Collect messages for 5 seconds
        let collection_result = timeout(Duration::from_secs(5), async {
            while let Some(msg_result) = read.next().await {
                if let Ok(Message::Binary(data)) = msg_result {
                    total_messages += 1;

                    // Parse the message
                    if let Ok(ParseResult::Event(event)) = IngesterManager::parse_message(&data) {
                        if let Some(commit) = event.commit {
                            // Count operation types
                            for op in commit.ops {
                                total_operations += 1;
                                match op.action.as_str() {
                                    "create" => total_creates += 1,
                                    "update" => total_updates += 1,
                                    "delete" => total_deletes += 1,
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        })
        .await;

        // Timeout is expected after 5 seconds
        drop(collection_result);

        // Print operation statistics for debugging
        tracing::info!(
            "disconnected from stream. received {total_messages} messages with {total_operations} total operations"
        );
        tracing::info!(
            "operation breakdown: {total_creates} creates, {total_updates} updates, {total_deletes} deletes"
        );

        // Validate that we received data
        assert!(
            total_messages > 0,
            "expected to receive at least one message from live firehose"
        );
        assert!(
            total_operations > 0,
            "expected to parse at least one operation from live firehose"
        );

        // User stated: "In any given 5 second window there will at least be create events"
        assert!(
            total_creates > 0,
            "expected at least one create operation in 5 second window, but got 0"
        );

        tracing::info!(
            "integration test complete - successfully parsed {total_operations} operations from live firehose"
        );
    }

    #[tokio::test]
    async fn test_event_to_index_jobs_conversion() {
        use crate::types::{CommitData, FirehoseEvent, RepoOp};

        let (storage, _dir) = setup_test_storage();

        // Create a firehose event with multiple operations
        let event = FirehoseEvent {
            seq: 12345,
            did: "did:plc:test123".to_owned(),
            time: "2024-01-01T00:00:00Z".to_owned(),
            kind: "commit".to_owned(),
            commit: Some(CommitData {
                cid: None,

                rev: "rev-abc".to_owned(),
                ops: vec![
                    RepoOp {
                        action: "create".to_owned(),
                        path: "app.bsky.feed.post/abc123".to_owned(),
                        cid: Some(
                            "bafyreihzwnyumvubacqyflkxpsejegc6sxwkcaxv3iwm3lrn3x45gxkioa"
                                .to_owned(),
                        ),
                    },
                    RepoOp {
                        action: "update".to_owned(),
                        path: "app.bsky.actor.profile/self".to_owned(),
                        cid: Some(
                            "bafyreihzwnyumvubacqyflkxpsejegc6sxwkcaxv3iwm3lrn3x45gxkioa"
                                .to_owned(),
                        ),
                    },
                    RepoOp {
                        action: "delete".to_owned(),
                        path: "app.bsky.feed.like/xyz789".to_owned(),
                        cid: None,
                    },
                ],
                blocks: vec![],
            }),
            identity: None,
            account: None,
        };

        // Queue should be empty initially
        assert_eq!(storage.firehose_live_len().unwrap(), 0);

        // Enqueue the event for indexing
        IngesterManager::enqueue_event_for_indexing(&storage, &event)
            .await
            .unwrap();

        // one job per operation, then the commit itself
        assert_eq!(storage.firehose_live_len().unwrap(), 4);

        // Dequeue and verify jobs (order not guaranteed)
        let mut jobs = Vec::new();
        while let Ok(Some((key, job))) = storage.dequeue_firehose_live() {
            jobs.push(job);
            storage.remove_firehose_live(&key).unwrap();
        }

        assert_eq!(jobs.len(), 4);
        assert_eq!(
            jobs.iter()
                .filter(|j| matches!(j.action, crate::types::WriteAction::Commit))
                .count(),
            1
        );

        // Verify we have one of each action type
        assert_eq!(
            jobs.iter()
                .filter(|j| matches!(j.action, crate::types::WriteAction::Create))
                .count(),
            1
        );
        assert_eq!(
            jobs.iter()
                .filter(|j| matches!(j.action, crate::types::WriteAction::Update))
                .count(),
            1
        );
        assert_eq!(
            jobs.iter()
                .filter(|j| matches!(j.action, crate::types::WriteAction::Delete))
                .count(),
            1
        );

        // Verify URIs are correct
        assert!(
            jobs.iter()
                .any(|j| j.uri == "at://did:plc:test123/app.bsky.feed.post/abc123")
        );
        assert!(
            jobs.iter()
                .any(|j| j.uri == "at://did:plc:test123/app.bsky.actor.profile/self")
        );
        assert!(
            jobs.iter()
                .any(|j| j.uri == "at://did:plc:test123/app.bsky.feed.like/xyz789")
        );

        // Queue should be empty again
        assert_eq!(storage.firehose_live_len().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_event_with_no_operations() {
        use crate::types::{CommitData, FirehoseEvent};

        let (storage, _dir) = setup_test_storage();

        let event = FirehoseEvent {
            seq: 12345,
            did: "did:plc:test123".to_owned(),
            time: "2024-01-01T00:00:00Z".to_owned(),
            kind: "commit".to_owned(),
            commit: Some(CommitData {
                rev: "rev-abc".to_owned(),
                ops: vec![], // No operations
                blocks: vec![],
                cid: None,
            }),
            identity: None,
            account: None,
        };

        // no record job, but the commit itself is queued so that progress
        // records it
        IngesterManager::enqueue_event_for_indexing(&storage, &event)
            .await
            .unwrap();
        assert_eq!(storage.firehose_live_len().unwrap(), 1);
        let (_, job) = storage.dequeue_firehose_live().unwrap().unwrap();
        assert!(matches!(job.action, crate::types::WriteAction::Commit));
        assert_eq!(job.uri, format!("at://{}", event.did));
        assert_eq!(job.rev, "rev-abc");
    }

    #[tokio::test]
    async fn test_event_with_no_commit() {
        use crate::types::FirehoseEvent;

        let (storage, _dir) = setup_test_storage();

        let event = FirehoseEvent {
            seq: 12345,
            did: "did:plc:test123".to_owned(),
            time: "2024-01-01T00:00:00Z".to_owned(),
            kind: "identity".to_owned(),
            commit: None, // No commit data
            identity: None,
            account: None,
        };

        // Should succeed but not enqueue anything
        IngesterManager::enqueue_event_for_indexing(&storage, &event)
            .await
            .unwrap();
        assert_eq!(storage.firehose_live_len().unwrap(), 0);
    }

    mod account_event_time_guard {
        use crate::ingester::IngesterManager;
        use deadpool_postgres::{Config, ManagerConfig, Pool, RecyclingMethod, Runtime};
        use tokio_postgres::NoTls;

        fn setup_test_pool() -> Pool {
            let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
                "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
            });
            let mut pg_config = Config::new();
            pg_config.url = Some(database_url);
            pg_config.manager = Some(ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            });
            pg_config.create_pool(Some(Runtime::Tokio1), NoTls).unwrap()
        }

        async fn seed_actor(pool: &Pool, did: &str) {
            let client = pool.get().await.unwrap();
            client
                .execute("DELETE FROM actor WHERE did = $1", &[&did])
                .await
                .unwrap();
            // actor.handle is unique in the canonical schema; derive one per did
            let handle = format!("{}.test", did.rsplit(':').next().unwrap());
            client
                .execute(
                    "INSERT INTO actor (did, handle, \"indexedAt\") VALUES ($1, $2, NOW()) \
                     ON CONFLICT (did) DO UPDATE SET handle = EXCLUDED.handle, \
                     \"upstreamStatus\" = NULL, \"accountEventAt\" = NULL",
                    &[&did, &handle],
                )
                .await
                .unwrap();
        }

        async fn read_actor(
            pool: &Pool,
            did: &str,
        ) -> (Option<String>, Option<chrono::DateTime<chrono::Utc>>) {
            let client = pool.get().await.unwrap();
            let row = client
                .query_one(
                    "SELECT \"upstreamStatus\", \"accountEventAt\" FROM actor WHERE did = $1",
                    &[&did],
                )
                .await
                .unwrap();
            (row.get(0), row.get(1))
        }

        #[tokio::test]
        async fn applies_first_event_when_column_is_null() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-first-event";
            seed_actor(&pool, did).await;

            IngesterManager::process_account_event(
                &pool,
                did,
                "2026-06-10T12:00:00Z",
                false,
                Some("deactivated"),
            )
            .await
            .unwrap();

            let (status, at) = read_actor(&pool, did).await;
            assert_eq!(status.as_deref(), Some("deactivated"));
            assert_eq!(
                at,
                Some(
                    "2026-06-10T12:00:00Z"
                        .parse::<chrono::DateTime<chrono::Utc>>()
                        .unwrap()
                )
            );
        }

        #[tokio::test]
        async fn newer_time_overwrites_older() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-newer-time";
            seed_actor(&pool, did).await;

            IngesterManager::process_account_event(
                &pool,
                did,
                "2026-06-10T12:00:00Z",
                false,
                Some("deactivated"),
            )
            .await
            .unwrap();
            IngesterManager::process_account_event(&pool, did, "2026-06-10T12:00:05Z", true, None)
                .await
                .unwrap();

            let (status, at) = read_actor(&pool, did).await;
            assert!(status.is_none(), "expected active row, got {status:?}");
            assert_eq!(
                at,
                Some(
                    "2026-06-10T12:00:05Z"
                        .parse::<chrono::DateTime<chrono::Utc>>()
                        .unwrap()
                )
            );
        }

        #[tokio::test]
        async fn stale_event_does_not_clobber_newer_state() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-stale-event";
            seed_actor(&pool, did).await;

            IngesterManager::process_account_event(&pool, did, "2026-06-10T12:00:05Z", true, None)
                .await
                .unwrap();
            IngesterManager::process_account_event(
                &pool,
                did,
                "2026-06-10T12:00:00Z",
                false,
                Some("deactivated"),
            )
            .await
            .unwrap();

            let (status, at) = read_actor(&pool, did).await;
            assert!(status.is_none(), "stale deactivate clobbered active state");
            assert_eq!(
                at,
                Some(
                    "2026-06-10T12:00:05Z"
                        .parse::<chrono::DateTime<chrono::Utc>>()
                        .unwrap()
                )
            );
        }

        #[tokio::test]
        async fn creates_the_actor_when_the_event_precedes_its_first_commit() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-account-before-commit";
            let client = pool.get().await.unwrap();
            client
                .execute("DELETE FROM actor WHERE did = $1", &[&did])
                .await
                .unwrap();

            IngesterManager::process_account_event(
                &pool,
                did,
                "2026-06-10T12:00:00Z",
                false,
                Some("takendown"),
            )
            .await
            .unwrap();

            let row = client
                .query_one(
                    "SELECT \"upstreamStatus\", \"accountEventAt\", handle, \"indexedAt\" \
                     FROM actor WHERE did = $1",
                    &[&did],
                )
                .await
                .unwrap();
            assert_eq!(
                row.get::<_, Option<String>>(0).as_deref(),
                Some("takendown")
            );
            assert_eq!(
                row.get::<_, Option<chrono::DateTime<chrono::Utc>>>(1),
                Some(
                    "2026-06-10T12:00:00Z"
                        .parse::<chrono::DateTime<chrono::Utc>>()
                        .unwrap()
                )
            );
            assert_eq!(row.get::<_, Option<String>>(2), None);
            // The row is as new as one a commit creates, so handle resolution
            // takes it at once.
            assert_eq!(
                row.get::<_, String>(3),
                crate::actor_handle::UNRESOLVED_INDEXED_AT
            );

            // The first commit's own actor insert leaves the status alone.
            crate::actor_handle::ensure_actor(&client, did)
                .await
                .unwrap();
            let (status, _at) = read_actor(&pool, did).await;
            assert_eq!(status.as_deref(), Some("takendown"));
        }

        #[tokio::test]
        async fn a_deletion_of_an_unknown_account_creates_no_row() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-deleted-unknown";
            let client = pool.get().await.unwrap();
            client
                .execute("DELETE FROM actor WHERE did = $1", &[&did])
                .await
                .unwrap();

            IngesterManager::process_account_event(
                &pool,
                did,
                "2026-06-10T12:00:00Z",
                false,
                Some("deleted"),
            )
            .await
            .unwrap();
            let rows = client
                .query("SELECT 1 FROM actor WHERE did = $1", &[&did])
                .await
                .unwrap();
            assert!(rows.is_empty());

            // A known account still takes the status.
            seed_actor(&pool, did).await;
            IngesterManager::process_account_event(
                &pool,
                did,
                "2026-06-10T12:00:05Z",
                false,
                Some("deleted"),
            )
            .await
            .unwrap();
            let (status, _at) = read_actor(&pool, did).await;
            assert_eq!(status.as_deref(), Some("deleted"));
        }

        #[tokio::test]
        async fn stores_an_unlisted_status_as_given_and_no_status_as_null() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-unlisted-status";
            seed_actor(&pool, did).await;

            IngesterManager::process_account_event(
                &pool,
                did,
                "2026-06-10T12:00:00Z",
                false,
                Some("throttled"),
            )
            .await
            .unwrap();
            let (status, _at) = read_actor(&pool, did).await;
            assert_eq!(status.as_deref(), Some("throttled"));

            IngesterManager::process_account_event(&pool, did, "2026-06-10T12:00:05Z", false, None)
                .await
                .unwrap();
            let (status, at) = read_actor(&pool, did).await;
            assert_eq!(status, None);
            assert_eq!(
                at,
                Some(
                    "2026-06-10T12:00:05Z"
                        .parse::<chrono::DateTime<chrono::Utc>>()
                        .unwrap()
                )
            );
        }

        #[tokio::test]
        async fn equal_time_is_idempotent_noop() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-equal-time";
            seed_actor(&pool, did).await;

            IngesterManager::process_account_event(
                &pool,
                did,
                "2026-06-10T12:00:00Z",
                false,
                Some("deactivated"),
            )
            .await
            .unwrap();
            IngesterManager::process_account_event(&pool, did, "2026-06-10T12:00:00Z", true, None)
                .await
                .unwrap();

            let (status, _at) = read_actor(&pool, did).await;
            assert_eq!(
                status.as_deref(),
                Some("deactivated"),
                "equal-time replay should not overwrite"
            );
        }

        #[tokio::test]
        async fn malformed_time_returns_error() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-malformed-time";
            seed_actor(&pool, did).await;

            let err =
                IngesterManager::process_account_event(&pool, did, "not-a-timestamp", true, None)
                    .await
                    .unwrap_err();
            assert!(
                err.to_string().contains("invalid account event time"),
                "unexpected error: {err}"
            );

            let (status, at) = read_actor(&pool, did).await;
            assert!(status.is_none());
            assert!(at.is_none());
        }
    }

    mod identity_event_upsert {
        use crate::ingester::IngesterManager;
        use deadpool_postgres::{Config, ManagerConfig, Pool, RecyclingMethod, Runtime};
        use tokio_postgres::NoTls;

        fn setup_test_pool() -> Pool {
            let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
                "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
            });
            let mut pg_config = Config::new();
            pg_config.url = Some(database_url);
            pg_config.manager = Some(ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            });
            pg_config.create_pool(Some(Runtime::Tokio1), NoTls).unwrap()
        }

        async fn delete_actor(pool: &Pool, did: &str) {
            let client = pool.get().await.unwrap();
            client
                .execute("DELETE FROM actor WHERE did = $1", &[&did])
                .await
                .unwrap();
        }

        async fn read_handle(pool: &Pool, did: &str) -> Option<Option<String>> {
            let client = pool.get().await.unwrap();
            client
                .query_opt("SELECT handle FROM actor WHERE did = $1", &[&did])
                .await
                .unwrap()
                .map(|row| row.get(0))
        }

        #[tokio::test]
        async fn creates_actor_row_for_unseen_did() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-identity-new";
            delete_actor(&pool, did).await;

            IngesterManager::process_identity_event(
                &pool,
                did,
                "2026-07-29T12:00:00.000Z",
                Some("Identity-New.Test"),
            )
            .await
            .unwrap();

            assert_eq!(
                read_handle(&pool, did).await,
                Some(Some("identity-new.test".to_owned()))
            );
            delete_actor(&pool, did).await;
        }

        #[tokio::test]
        async fn updates_handle_for_known_did() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-identity-known";
            delete_actor(&pool, did).await;
            let client = pool.get().await.unwrap();
            let inserted = client
                .execute(
                    "INSERT INTO actor (did, handle, \"indexedAt\") \
                     VALUES ($1, 'identity-old.test', '2026-01-01T00:00:00.000Z')",
                    &[&did],
                )
                .await
                .unwrap();
            assert_eq!(inserted, 1);

            IngesterManager::process_identity_event(
                &pool,
                did,
                "2026-07-29T12:00:00.000Z",
                Some("identity-renamed.test"),
            )
            .await
            .unwrap();

            assert_eq!(
                read_handle(&pool, did).await,
                Some(Some("identity-renamed.test".to_owned()))
            );
            delete_actor(&pool, did).await;
        }

        #[tokio::test]
        async fn releases_handle_held_by_another_actor() {
            let pool = setup_test_pool();
            let previous = "did:plc:wintermute-test-identity-previous";
            let current = "did:plc:wintermute-test-identity-current";
            delete_actor(&pool, previous).await;
            delete_actor(&pool, current).await;
            let client = pool.get().await.unwrap();
            client
                .execute(
                    "INSERT INTO actor (did, handle, \"indexedAt\") \
                     VALUES ($1, 'identity-moved.test', '2026-01-01T00:00:00.000Z')",
                    &[&previous],
                )
                .await
                .unwrap();

            IngesterManager::process_identity_event(
                &pool,
                current,
                "2026-07-29T12:00:00.000Z",
                Some("identity-moved.test"),
            )
            .await
            .unwrap();

            assert_eq!(
                read_handle(&pool, current).await,
                Some(Some("identity-moved.test".to_owned()))
            );
            assert_eq!(read_handle(&pool, previous).await, Some(None));
            delete_actor(&pool, previous).await;
            delete_actor(&pool, current).await;
        }

        #[tokio::test]
        async fn null_handle_clears_the_stored_handle() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-identity-null";
            delete_actor(&pool, did).await;
            let mut client = pool.get().await.unwrap();
            for handle in [Some("identity-null.test"), None] {
                crate::actor_handle::upsert_actor_handle(
                    &mut client,
                    did,
                    handle,
                    "2026-07-29T12:00:00.000Z",
                )
                .await
                .unwrap();
                assert_eq!(
                    read_handle(&pool, did).await,
                    Some(handle.map(str::to_owned))
                );
            }
            delete_actor(&pool, did).await;
        }

        #[tokio::test]
        async fn concurrent_events_for_one_new_did_do_not_conflict() {
            let pool = setup_test_pool();
            let did = "did:plc:wintermute-test-identity-race";
            delete_actor(&pool, did).await;
            let mut tasks = Vec::new();
            for _ in 0..8 {
                let pool = pool.clone();
                tasks.push(tokio::spawn(async move {
                    IngesterManager::process_identity_event(
                        &pool,
                        did,
                        "2026-07-29T12:00:00.000Z",
                        Some("identity-race.test"),
                    )
                    .await
                }));
            }
            let mut failures = Vec::new();
            for t in tasks {
                if let Err(e) = t.await.unwrap() {
                    failures.push(e.to_string());
                }
            }
            assert_eq!(
                read_handle(&pool, did).await,
                Some(Some("identity-race.test".to_owned()))
            );
            delete_actor(&pool, did).await;
            assert!(failures.is_empty(), "{failures:?}");
        }
    }

    mod pds_verification {
        use crate::ingester::parse_active_flag;

        #[test]
        fn typical_active_true() {
            let body = r#"{"did":"did:plc:abc","active":true,"rev":"3xx"}"#;
            assert_eq!(parse_active_flag(body), Some(true));
        }

        #[test]
        fn deactivated_with_status() {
            let body = r#"{"did":"did:plc:abc","active":false,"status":"deactivated"}"#;
            assert_eq!(parse_active_flag(body), Some(false));
        }

        #[test]
        fn missing_active_field() {
            let body = r#"{"did":"did:plc:abc"}"#;
            assert_eq!(parse_active_flag(body), None);
        }

        #[test]
        fn non_boolean_active() {
            let body = r#"{"did":"did:plc:abc","active":"yes"}"#;
            assert_eq!(parse_active_flag(body), None);
        }

        #[test]
        fn malformed_json() {
            assert_eq!(parse_active_flag("not json"), None);
        }

        #[test]
        fn empty_body() {
            assert_eq!(parse_active_flag(""), None);
        }
    }

    mod batched_intake {
        use super::Limits;
        use super::{create_commit_message, setup_test_storage};
        use crate::ingester::{ConnectionResult, IngesterManager, get_cursor_from_postgres};
        use crate::reconcile::{Provenance, Source};
        use crate::storage::Storage;
        use crate::types::IndexJob;
        use deadpool_postgres::{Config, ManagerConfig, Pool, RecyclingMethod, Runtime};
        use futures::{SinkExt, StreamExt};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicI64, Ordering};
        use std::time::Duration;
        use tokio_postgres::NoTls;
        use tokio_tungstenite::tungstenite::Message;

        const TIME: &str = "2024-01-01T00:00:00Z";
        const POST_CID: &str = "bafyreihzwnyumvubacqyflkxpsejegc6sxwkcaxv3iwm3lrn3x45gxkioa";

        fn pool_for(url: String) -> Arc<Pool> {
            let mut pg_config = Config::new();
            pg_config.url = Some(url);
            pg_config.manager = Some(ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            });
            Arc::new(pg_config.create_pool(Some(Runtime::Tokio1), NoTls).unwrap())
        }

        async fn test_pool() -> Arc<Pool> {
            let pool = pool_for(std::env::var("DATABASE_URL").unwrap_or_else(|_| {
                "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
            }));
            pool.get()
                .await
                .unwrap()
                .batch_execute(crate::reconcile::SCHEMA_DDL)
                .await
                .unwrap();
            pool
        }

        fn unreachable_pool() -> Arc<Pool> {
            pool_for("postgresql://postgres:postgres@127.0.0.1:1/none".to_owned())
        }

        fn unique(prefix: &str) -> String {
            format!("{prefix}{:016x}", rand::random::<u64>())
        }

        async fn set_generation(pool: &Pool, did: &str, generation: i64) {
            pool.get()
                .await
                .unwrap()
                .execute(
                    "INSERT INTO wintermute.did_generation (did, generation) VALUES ($1, $2) \
                     ON CONFLICT (did) DO UPDATE SET generation = EXCLUDED.generation",
                    &[&did, &generation],
                )
                .await
                .unwrap();
        }

        fn commit(seq: i64, did: &str, ops: Vec<(&str, &str, Option<&str>)>) -> Vec<u8> {
            create_commit_message(seq, did, TIME, &format!("rev-{seq}"), vec![], ops)
        }

        fn framed<B: serde::Serialize>(kind: &str, body: &B) -> Vec<u8> {
            #[derive(serde::Serialize)]
            struct Header {
                t: String,
                op: u8,
            }
            let mut bytes = Vec::new();
            let header = Header {
                t: kind.to_owned(),
                op: 1,
            };
            ciborium::ser::into_writer(&header, &mut bytes).unwrap();
            serde_ipld_dagcbor::to_writer(&mut bytes, body).unwrap();
            bytes
        }

        fn info(kind: &str, name: &str) -> Vec<u8> {
            #[derive(serde::Serialize)]
            struct Body {
                name: String,
                message: Option<String>,
            }
            framed(
                kind,
                &Body {
                    name: name.to_owned(),
                    message: None,
                },
            )
        }

        fn identity(seq: i64, did: &str, handle: &str) -> Vec<u8> {
            framed(
                "#identity",
                &rsky_lexicon::com::atproto::sync::SubscribeReposIdentity {
                    did: did.to_owned(),
                    handle: Some(handle.to_owned()),
                    seq,
                    time: TIME.parse().unwrap(),
                },
            )
        }

        fn account(seq: i64, did: &str) -> Vec<u8> {
            framed(
                "#account",
                &rsky_lexicon::com::atproto::sync::SubscribeReposAccount {
                    seq,
                    did: did.to_owned(),
                    time: TIME.parse().unwrap(),
                    active: true,
                    status: None,
                },
            )
        }

        fn sync(seq: i64, did: &str) -> Vec<u8> {
            framed(
                "#sync",
                &rsky_lexicon::com::atproto::sync::SubscribeReposSync {
                    seq,
                    did: did.to_owned(),
                    blocks: vec![],
                    rev: format!("rev-{seq}"),
                    time: TIME.parse().unwrap(),
                },
            )
        }

        fn queued(storage: &Storage) -> Vec<IndexJob> {
            storage
                .dequeue_firehose_live_batch(10_000)
                .unwrap()
                .into_iter()
                .map(|(_, job)| job)
                .collect()
        }

        fn stamp(generation: Option<i64>, seq: i64) -> Provenance {
            Provenance {
                generation,
                source: Source::Firehose { seq },
            }
        }

        fn errors(label: &str) -> u64 {
            crate::metrics::INGESTER_ERRORS_TOTAL
                .with_label_values(&[label])
                .get()
        }

        async fn eventually<F, Fut>(mut check: F)
        where
            F: FnMut() -> Fut,
            Fut: std::future::Future<Output = bool>,
        {
            for _ in 0..500 {
                if check().await {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("condition not reached within 5s");
        }

        #[tokio::test]
        async fn commits_are_queued_in_order_with_their_generation() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let reconciled = unique("did:plc:reconciled");
            let fresh = unique("did:plc:fresh");
            set_generation(&pool, &reconciled, 7).await;
            let frames = vec![
                commit(
                    101,
                    &reconciled,
                    vec![("create", "app.bsky.feed.post/a", Some(POST_CID))],
                ),
                commit(102, &fresh, vec![]),
                commit(
                    103,
                    &reconciled,
                    vec![("delete", "app.bsky.feed.post/a", None)],
                ),
            ];
            let last_seq = AtomicI64::new(0);

            let future_cursor =
                IngesterManager::ingest_frames(&storage, &pool, &frames, &last_seq).await;

            assert!(!future_cursor);
            assert_eq!(last_seq.load(Ordering::Relaxed), 103);
            let jobs = queued(&storage);
            let summary: Vec<_> = jobs
                .iter()
                .map(|job| {
                    (
                        job.uri.clone(),
                        format!("{:?}", job.action),
                        job.provenance.clone(),
                    )
                })
                .collect();
            assert_eq!(
                summary,
                vec![
                    (
                        format!("at://{reconciled}/app.bsky.feed.post/a"),
                        "Create".to_owned(),
                        Some(stamp(Some(7), 101))
                    ),
                    (
                        format!("at://{reconciled}"),
                        "Commit".to_owned(),
                        Some(stamp(Some(7), 101))
                    ),
                    (
                        format!("at://{fresh}"),
                        "Commit".to_owned(),
                        Some(stamp(None, 102))
                    ),
                    (
                        format!("at://{reconciled}/app.bsky.feed.post/a"),
                        "Delete".to_owned(),
                        Some(stamp(Some(7), 103))
                    ),
                    (
                        format!("at://{reconciled}"),
                        "Commit".to_owned(),
                        Some(stamp(Some(7), 103))
                    ),
                ]
            );
        }

        #[tokio::test]
        async fn a_future_cursor_ends_the_run_after_queueing_what_came_before() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let did = unique("did:plc:future");
            let frames = vec![
                commit(201, &did, vec![]),
                info("#error", "FutureCursor"),
                commit(202, &did, vec![]),
            ];
            let last_seq = AtomicI64::new(0);

            let future_cursor =
                IngesterManager::ingest_frames(&storage, &pool, &frames, &last_seq).await;

            assert!(future_cursor);
            assert_eq!(last_seq.load(Ordering::Relaxed), 201);
            let jobs = queued(&storage);
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0].provenance, Some(stamp(None, 201)));
        }

        #[tokio::test]
        async fn frames_without_events_queue_nothing_and_keep_the_cursor() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let frames = vec![
                vec![0xff, 0x00, 0x01],
                info("#info", "OutdatedCursor"),
                info("#info", "SomethingElse"),
            ];
            let last_seq = AtomicI64::new(55);

            let future_cursor =
                IngesterManager::ingest_frames(&storage, &pool, &frames, &last_seq).await;

            assert!(!future_cursor);
            assert_eq!(last_seq.load(Ordering::Relaxed), 55);
            assert_eq!(storage.firehose_live_len().unwrap(), 0);
        }

        #[tokio::test]
        async fn identity_and_account_events_are_applied_and_advance_the_cursor() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let did = unique("did:plc:ident");
            let handle = format!("{}.test", did.rsplit(':').next().unwrap());
            pool.get()
                .await
                .unwrap()
                .execute(
                    "INSERT INTO actor (did, handle, \"indexedAt\") VALUES ($1, $2, NOW())",
                    &[&did, &format!("seed-{handle}")],
                )
                .await
                .unwrap();
            let frames = vec![identity(301, &did, &handle), account(302, &did)];
            let last_seq = AtomicI64::new(0);

            let future_cursor =
                IngesterManager::ingest_frames(&storage, &pool, &frames, &last_seq).await;

            assert!(!future_cursor);
            assert_eq!(last_seq.load(Ordering::Relaxed), 302);
            assert_eq!(storage.firehose_live_len().unwrap(), 0);
            eventually(|| async {
                let row = pool
                    .get()
                    .await
                    .unwrap()
                    .query_opt(
                        "SELECT handle, \"accountEventAt\" IS NOT NULL FROM actor WHERE did = $1",
                        &[&did],
                    )
                    .await
                    .unwrap();
                row.is_some_and(|row| {
                    row.get::<_, Option<String>>(0).as_deref() == Some(handle.as_str())
                        && row.get::<_, bool>(1)
                })
            })
            .await;
            pool.get()
                .await
                .unwrap()
                .execute("DELETE FROM actor WHERE did = $1", &[&did])
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn a_sync_event_advances_the_cursor_without_queueing() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let frames = vec![sync(401, "did:web:127.0.0.1%3A1")];
            let last_seq = AtomicI64::new(0);

            let future_cursor =
                IngesterManager::ingest_frames(&storage, &pool, &frames, &last_seq).await;

            tokio::task::yield_now().await;
            assert!(!future_cursor);
            assert_eq!(last_seq.load(Ordering::Relaxed), 401);
            assert_eq!(storage.firehose_live_len().unwrap(), 0);
        }

        #[tokio::test]
        async fn a_failed_generation_read_still_queues_every_job() {
            let pool = unreachable_pool();
            let (storage, _dir) = setup_test_storage();
            let did = unique("did:plc:nodb");
            let identity_failures = errors("identity_failed");
            let account_failures = errors("account_failed");
            let frames = vec![
                commit(501, &did, vec![]),
                identity(502, &did, "nodb.test"),
                account(503, &did),
                commit(504, &did, vec![]),
            ];
            let last_seq = AtomicI64::new(0);

            let future_cursor =
                IngesterManager::ingest_frames(&storage, &pool, &frames, &last_seq).await;

            assert!(!future_cursor);
            assert_eq!(last_seq.load(Ordering::Relaxed), 504);
            let stamps: Vec<_> = queued(&storage)
                .into_iter()
                .map(|job| job.provenance)
                .collect();
            assert_eq!(stamps, vec![Some(stamp(None, 501)), Some(stamp(None, 504))]);
            eventually(|| async {
                errors("identity_failed") == identity_failures + 1
                    && errors("account_failed") == account_failures + 1
            })
            .await;
        }

        async fn serve<F, Fut>(script: F) -> (String, tokio::task::JoinHandle<()>)
        where
            F: FnOnce(tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> Fut
                + Send
                + 'static,
            Fut: std::future::Future<Output = ()> + Send,
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hostname = format!("ws://127.0.0.1:{}", listener.local_addr().unwrap().port());
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                script(tokio_tungstenite::accept_async(tcp).await.unwrap()).await;
            });
            (hostname, server)
        }

        async fn forget_cursor(pool: &Pool, hostname: &str) {
            pool.get()
                .await
                .unwrap()
                .execute(
                    "DELETE FROM sub_state WHERE service = $1",
                    &[&format!("firehose:{hostname}")],
                )
                .await
                .unwrap();
        }

        async fn saved_cursor(pool: &Pool, hostname: &str) -> Option<i64> {
            get_cursor_from_postgres(pool, &format!("firehose:{hostname}"))
                .await
                .unwrap()
        }

        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_closed_stream_queues_every_frame_and_saves_the_last_seq() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let did = unique("did:plc:stream");
            let frames: Vec<_> = (1..=600).map(|seq| commit(seq, &did, vec![])).collect();
            let (hostname, server) = serve(|mut ws| async move {
                for frame in frames {
                    ws.send(Message::Binary(frame)).await.unwrap();
                }
                ws.close(None).await.unwrap();
                while ws.next().await.is_some() {}
            })
            .await;
            forget_cursor(&pool, &hostname).await;

            let result = IngesterManager::connect_and_stream(&storage, &hostname, &pool).await;

            server.await.unwrap();
            assert!(matches!(result, ConnectionResult::Closed));
            let seqs: Vec<_> = queued(&storage)
                .into_iter()
                .map(|job| job.provenance)
                .collect();
            let expected: Vec<_> = (1..=600).map(|seq| Some(stamp(None, seq))).collect();
            assert_eq!(seqs, expected);
            assert_eq!(saved_cursor(&pool, &hostname).await, Some(600));
            forget_cursor(&pool, &hostname).await;
        }

        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_label_stream_is_opened_at_its_cursor_and_stored_as_it_comes() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let (stored, mut more) = tokio::sync::mpsc::channel::<()>(1);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let service = format!("labels:ws://127.0.0.1:{port}");
            // Written another way, under which its cursor was saved until now.
            let host = format!("http://127.0.0.1:{port}/");
            let former = format!("labels:{host}");
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut asked = String::new();
                let mut ws = tokio_tungstenite::accept_hdr_async(
                    tcp,
                    |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                     response| {
                        asked = request.uri().to_string();
                        Ok(response)
                    },
                )
                .await
                .unwrap();
                for seq in [8, 9] {
                    let message = super::create_label_message(seq, vec![]);
                    ws.send(Message::Binary(message)).await.unwrap();
                    more.recv().await.unwrap();
                }
                ws.close(None).await.unwrap();
                while ws.next().await.is_some() {}
                asked
            });
            crate::ingester::set_cursor_in_postgres(&pool, &former, 7)
                .await
                .unwrap();

            let cursor = || async { get_cursor_from_postgres(&pool, &service).await.unwrap() };
            let follow = async {
                for seq in [8, 9] {
                    eventually(|| async { cursor().await == Some(seq) }).await;
                    stored.send(()).await.unwrap();
                }
            };
            let limits = Limits::default();
            let (streamed, ()) = tokio::join!(
                super::connect_and_stream(&storage, &host, &pool, &limits),
                follow
            );
            streamed.unwrap();
            let asked = server.await.unwrap();
            assert_eq!(asked, "/xrpc/com.atproto.label.subscribeLabels?cursor=7");
            let kept = get_cursor_from_postgres(&pool, &former).await.unwrap();
            assert_eq!(kept, None);
            pool.get()
                .await
                .unwrap()
                .execute("DELETE FROM sub_state WHERE service = $1", &[&service])
                .await
                .unwrap();
        }

        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_second_label_subscriber_connects_only_when_it_takes_over() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let service = format!("labels:ws://127.0.0.1:{port}");
            // The second has the host written another way.
            let host = format!("http://127.0.0.1:{port}/");
            let limits = Limits {
                claim_again: Duration::from_millis(10),
                ..Limits::default()
            };
            crate::ingester::set_cursor_in_postgres(&pool, &service, 7)
                .await
                .unwrap();
            let mut first = super::claimed(&pool, &service).await;

            let second = super::connect_and_stream(&storage, &host, &pool, &limits);
            let first = async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let event = crate::types::LabelEvent {
                    seq: 9,
                    labels: vec![],
                };
                first.store(&[event]).await.unwrap();
                drop(first);
                let (tcp, _) = listener.accept().await.unwrap();
                let mut asked = String::new();
                let mut ws = tokio_tungstenite::accept_hdr_async(
                    tcp,
                    |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                     response| {
                        asked = request.uri().to_string();
                        Ok(response)
                    },
                )
                .await
                .unwrap();
                ws.close(None).await.unwrap();
                while ws.next().await.is_some() {}
                asked
            };
            let (streamed, asked) = tokio::join!(second, first);
            streamed.unwrap();
            assert_eq!(asked, "/xrpc/com.atproto.label.subscribeLabels?cursor=9");

            // One that is still waiting at shutdown never connects.
            let first = super::claimed(&pool, &service).await;
            drop(listener);
            let second = super::connect_and_stream(&storage, &host, &pool, &limits);
            let shutdown = async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                crate::SHUTDOWN.store(true, Ordering::Relaxed);
            };
            let (streamed, ()) = tokio::join!(second, shutdown);
            crate::SHUTDOWN.store(false, Ordering::Relaxed);
            streamed.unwrap();
            drop(first);
            pool.get()
                .await
                .unwrap()
                .execute("DELETE FROM sub_state WHERE service = $1", &[&service])
                .await
                .unwrap();
        }

        /// A service that takes the connection and then does nothing with it,
        /// before or after the handshake.
        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_label_service_that_stalls_is_given_up() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            for (greets, expected) in [(false, "connecting"), (true, "nothing heard")] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let host = format!("ws://127.0.0.1:{}", listener.local_addr().unwrap().port());
                let server = tokio::spawn(async move {
                    let (tcp, _) = listener.accept().await.unwrap();
                    if greets {
                        let _ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                        std::future::pending::<()>().await;
                    }
                    std::future::pending::<()>().await;
                });
                let limits = Limits {
                    connect: Duration::from_millis(if greets { 10_000 } else { 100 }),
                    silence: Duration::from_millis(300),
                    ..Limits::default()
                };
                let streamed = super::connect_and_stream(&storage, &host, &pool, &limits);
                let streamed = tokio::time::timeout(Duration::from_secs(20), streamed).await;
                let error = streamed.expect("a stall has no limit").unwrap_err();
                assert!(error.to_string().contains(expected), "{error}");
                server.abort();
                drop(super::claimed(&pool, &format!("labels:{host}")).await);
            }
        }

        /// The service is asked whether it is there, and one that answers is
        /// followed however little it has to say.
        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_label_service_that_answers_pings_is_kept() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let (host, server) = serve(|mut ws| async move {
                let mut pings = 0;
                while pings < 6 {
                    let message = ws.next().await.unwrap().unwrap();
                    pings += u32::from(message.is_ping());
                }
                ws.flush().await.unwrap();
                ws.close(None).await.unwrap();
                while ws.next().await.is_some() {}
            })
            .await;
            let limits = Limits {
                silence: Duration::from_millis(1200),
                ..Limits::default()
            };
            super::connect_and_stream(&storage, &host, &pool, &limits)
                .await
                .unwrap();
            server.await.unwrap();
        }

        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_label_session_that_ends_is_followed_by_another() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host = format!("ws://127.0.0.1:{}", listener.local_addr().unwrap().port());
            let service = format!("labels:{host}");
            let limits = Limits {
                claim_again: Duration::from_millis(5),
                reconnect: Duration::from_millis(300),
                ..Limits::default()
            };
            let cursor = || async { get_cursor_from_postgres(&pool, &service).await.unwrap() };
            let accept = async || {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut asked = String::new();
                let ws = tokio_tungstenite::accept_hdr_async(
                    tcp,
                    |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                     response| {
                        asked = request.uri().query().unwrap().to_owned();
                        Ok(response)
                    },
                )
                .await
                .unwrap();
                (ws, asked)
            };
            let label = |seq| Message::Binary(super::create_label_message(seq, vec![]));
            let serve = async {
                let (mut ws, asked) = accept().await;
                assert_eq!(asked, "cursor=0");
                ws.send(label(8)).await.unwrap();
                eventually(|| async { cursor().await == Some(8) }).await;
                pool.get()
                    .await
                    .unwrap()
                    .execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_locks \
                         WHERE locktype = 'advisory' AND classid = 3 \
                           AND objid::bigint = (hashtext($1)::bigint & 4294967295)",
                        &[&service],
                    )
                    .await
                    .unwrap();
                let ended = std::time::Instant::now();
                ws.send(label(9)).await.unwrap();
                let (mut ws, asked) = accept().await;
                assert_eq!(asked, "cursor=8");
                assert!(ended.elapsed() >= limits.reconnect);
                ws.send(label(9)).await.unwrap();
                eventually(|| async { cursor().await == Some(9) }).await;
                crate::SHUTDOWN.store(true, Ordering::Relaxed);
            };
            tokio::join!(super::follow(&storage, &host, &pool, &limits), serve);
            crate::SHUTDOWN.store(false, Ordering::Relaxed);
            pool.get()
                .await
                .unwrap()
                .execute("DELETE FROM sub_state WHERE service = $1", &[&service])
                .await
                .unwrap();
        }

        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_label_stream_that_closes_is_opened_again() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host = format!("ws://127.0.0.1:{}", listener.local_addr().unwrap().port());
            let limits = Limits {
                claim_again: Duration::from_millis(5),
                reconnect: Duration::from_millis(300),
                ..Limits::default()
            };
            let close = async || {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                ws.close(None).await.unwrap();
                while ws.next().await.is_some() {}
            };
            let serve = async {
                let closed = std::time::Instant::now();
                close().await;
                let (tcp, _) = listener.accept().await.unwrap();
                assert!(closed.elapsed() >= limits.reconnect);
                crate::SHUTDOWN.store(true, Ordering::Relaxed);
                drop(tcp);
            };
            tokio::join!(super::follow(&storage, &host, &pool, &limits), serve);
            crate::SHUTDOWN.store(false, Ordering::Relaxed);
        }

        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_label_subscriber_stops_at_shutdown() {
            let (storage, _dir) = setup_test_storage();
            test_pool().await;
            let (host, server) = serve(|mut ws| async move {
                crate::SHUTDOWN.store(true, Ordering::Relaxed);
                ws.close(None).await.unwrap();
                while ws.next().await.is_some() {}
            })
            .await;
            let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
                "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned()
            });
            let subscribed = super::subscribe_labels(Arc::new(storage), host, url).await;
            crate::SHUTDOWN.store(false, Ordering::Relaxed);
            subscribed.unwrap();
            server.await.unwrap();
        }

        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_dropped_stream_saves_the_last_seq_and_reports_the_error() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let did = unique("did:plc:dropped");
            let frames: Vec<_> = (1..=40).map(|seq| commit(seq, &did, vec![])).collect();
            let (hostname, server) = serve(|mut ws| async move {
                for frame in frames {
                    ws.send(Message::Binary(frame)).await.unwrap();
                }
            })
            .await;
            forget_cursor(&pool, &hostname).await;

            let result = IngesterManager::connect_and_stream(&storage, &hostname, &pool).await;

            server.await.unwrap();
            assert!(matches!(result, ConnectionResult::Error(_)));
            assert_eq!(queued(&storage).len(), 40);
            assert_eq!(saved_cursor(&pool, &hostname).await, Some(40));
            forget_cursor(&pool, &hostname).await;
        }

        #[tokio::test]
        #[serial_test::serial(shutdown_flag)]
        async fn a_future_cursor_on_the_stream_ends_the_connection() {
            let pool = test_pool().await;
            let (storage, _dir) = setup_test_storage();
            let did = unique("did:plc:ahead");
            let (hostname, server) = serve(|mut ws| async move {
                ws.send(Message::Binary(commit(1, &did, vec![])))
                    .await
                    .unwrap();
                ws.send(Message::Binary(info("#error", "FutureCursor")))
                    .await
                    .unwrap();
                while ws.next().await.is_some() {}
            })
            .await;
            forget_cursor(&pool, &hostname).await;

            let result = IngesterManager::connect_and_stream(&storage, &hostname, &pool).await;

            assert!(matches!(result, ConnectionResult::FutureCursor));
            assert_eq!(queued(&storage).len(), 1);
            server.abort();
        }
    }
}
