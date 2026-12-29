//! Label events against a live Postgres (`DATABASE_URL`).

use super::IndexerManager;
use super::labels::{Limits, Stream, configure, store};
use crate::types::{Label, LabelEvent};
use deadpool_postgres::{Object, Pool};
use std::time::Duration;

const CTS: &str = "2026-01-01T00:00:00.000Z";

async fn pool(src: &str) -> Pool {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned());
    let pool = crate::config::create_pg_pool(&url, crate::config::pg_pool_config(4)).unwrap();
    pool.get()
        .await
        .unwrap()
        .execute("DELETE FROM label WHERE src = $1", &[&src])
        .await
        .unwrap();
    pool
}

fn label(src: &str, cid: Option<&str>, val: &str, neg: bool) -> Label {
    Label {
        src: src.to_owned(),
        uri: "at://did:plc:labelled/app.bsky.feed.post/r".to_owned(),
        cid: cid.map(str::to_owned),
        val: val.to_owned(),
        neg,
        cts: CTS.to_owned(),
        exp: None,
    }
}

fn event(seq: i64, labels: Vec<Label>) -> LabelEvent {
    LabelEvent { seq, labels }
}

/// `(cid, val)` of the labels that apply.
async fn applying(pool: &Pool, src: &str) -> Vec<(String, String)> {
    pool.get()
        .await
        .unwrap()
        .query(
            "SELECT cid, val FROM label WHERE src = $1 AND NOT neg ORDER BY cid, val COLLATE \"C\"",
            &[&src],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(cid, val)| ((*cid).to_owned(), (*val).to_owned()))
        .collect()
}

/// Whether events are stored together or one by one, the end is the same.
#[tokio::test]
async fn events_stored_together_end_as_they_do_one_by_one() {
    let src = "did:plc:labels-order";
    let events = [
        event(1, vec![label(src, Some("a"), "!takedown", false)]),
        event(
            2,
            vec![
                label(src, Some("b"), "!takedown", false),
                label(src, Some("b"), "spam", false),
            ],
        ),
        event(3, vec![label(src, None, "!takedown", true)]),
        event(4, vec![label(src, Some("c"), "!takedown", false)]),
        event(5, vec![label(src, Some("a"), "spam", true)]),
        event(6, vec![label(src, Some("b"), "!takedown", false)]),
    ];
    let expected = pairs(&[("b", "!takedown"), ("c", "!takedown")]);
    for size in 1..=events.len() {
        let pool = pool(src).await;
        for run in events.chunks(size) {
            store(&pool, run).await.unwrap();
        }
        assert_eq!(applying(&pool, src).await, expected, "{size} at a time");
    }
}

/// Claims the stream `service` once the subscriber that held it is gone, which must be soon.
async fn claimed(pool: &Pool, service: &str) -> Stream {
    claimed_within(pool, service, &Limits::default()).await
}

async fn claimed_within(pool: &Pool, service: &str, limits: &Limits) -> Stream {
    let claim = async {
        loop {
            if let Some(stream) = Stream::claim(pool, service, limits).await.unwrap() {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), claim)
        .await
        .expect("the stream is still taken")
}

async fn saved_cursor(pool: &Pool, service: &str) -> i64 {
    pool.get()
        .await
        .unwrap()
        .query_one(
            "SELECT cursor FROM sub_state WHERE service = $1",
            &[&service],
        )
        .await
        .unwrap()
        .get(0)
}

async fn save_cursor(pool: &Pool, service: &str, cursor: i64) {
    pool.get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO sub_state (service, cursor) VALUES ($1, $2) \
             ON CONFLICT (service) DO UPDATE SET cursor = EXCLUDED.cursor",
            &[&service, &cursor],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn labels_stored_by_another_are_not_stored_again() {
    let src = "did:plc:labels-overlap";
    let pool = pool(src).await;
    save_cursor(&pool, src, 19).await;
    let events = [
        event(20, vec![label(src, None, "!takedown", true)]),
        event(21, vec![label(src, None, "!takedown", false)]),
        event(22, vec![label(src, None, "spam", false)]),
    ];
    let mut stream = claimed(&pool, src).await;
    store(&pool, &events[..2]).await.unwrap();
    save_cursor(&pool, src, 21).await;
    for at in 0..2 {
        stream.store(&events[at..=at]).await.unwrap();
        assert_eq!(applying(&pool, src).await, pairs(&[("", "!takedown")]));
        assert_eq!(saved_cursor(&pool, src).await, 21);
    }
    stream.store(&events[1..]).await.unwrap();
    assert_eq!(
        applying(&pool, src).await,
        pairs(&[("", "!takedown"), ("", "spam")])
    );
    assert_eq!(saved_cursor(&pool, src).await, 22);
}

#[tokio::test]
async fn a_stream_waits_for_another_to_finish_storing() {
    let src = "did:plc:labels-wait";
    let pool = pool(src).await;
    save_cursor(&pool, src, 19).await;
    let mut stream = claimed(&pool, src).await;
    let mut other = pool.get().await.unwrap();
    let other_pid: i32 = other
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let txn = other.transaction().await.unwrap();
    txn.execute(
        "UPDATE sub_state SET cursor = 21 WHERE service = $1",
        &[&src],
    )
    .await
    .unwrap();
    let late = tokio::spawn(async move {
        let late = [event(20, vec![label(src, None, "spam", false)])];
        stream.store(&late).await
    });
    let watcher = pool.get().await.unwrap();
    loop {
        let waiting: i64 = watcher
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
                &[&other_pid],
            )
            .await
            .unwrap()
            .get(0);
        if waiting > 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    txn.commit().await.unwrap();
    late.await.unwrap().unwrap();
    assert_eq!(applying(&pool, src).await, []);
    assert_eq!(saved_cursor(&pool, src).await, 21);
}

/// When a labeler restarts its numbering, only the order one subscriber received the events in tells which label is later.
#[tokio::test]
async fn one_subscriber_at_a_time_follows_a_service_that_starts_over() {
    let src = "did:plc:labels-restart";
    let pool = pool(src).await;
    save_cursor(&pool, src, 100).await;
    let add = |seq, val| event(seq, vec![label(src, None, val, false)]);
    let mut first = claimed(&pool, src).await;
    assert!(
        Stream::claim(&pool, src, &Limits::default())
            .await
            .unwrap()
            .is_none()
    );

    let negated = event(2, vec![label(src, None, "a", true)]);
    let events = [add(101, "a"), add(1, "b"), negated];
    first.store(&events).await.unwrap();
    assert_eq!((first.received(), saved_cursor(&pool, src).await), (2, 2));
    assert!(
        Stream::claim(&pool, src, &Limits::default())
            .await
            .unwrap()
            .is_none()
    );

    // What takes over goes on from where the first one ended.
    drop(first);
    let mut second = claimed(&pool, src).await;
    assert_eq!(second.received(), 2);
    second.store(&[add(3, "c")]).await.unwrap();
    assert_eq!(saved_cursor(&pool, src).await, 3);
    assert_eq!(applying(&pool, src).await, pairs(&[("", "b"), ("", "c")]));
}

#[tokio::test]
async fn a_subscriber_that_loses_its_connection_can_no_longer_store() {
    let src = "did:plc:labels-severed";
    let pool = pool(src).await;
    save_cursor(&pool, src, 5).await;
    let mut severed = claimed(&pool, src).await;
    let ended: bool = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' \
             AND classid = 3 AND objid::bigint = (hashtext($1)::bigint & 4294967295)",
            &[&src],
        )
        .await
        .unwrap()
        .get(0);
    assert!(ended);
    let next = claimed(&pool, src).await;
    let late = [event(6, vec![label(src, None, "spam", false)])];
    severed.store(&late).await.unwrap_err();
    assert_eq!(severed.received(), 5);
    assert_eq!(next.received(), 5);
    assert_eq!(saved_cursor(&pool, src).await, 5);
    assert_eq!(applying(&pool, src).await, []);
}

/// The session that holds `service`, and its last query.
async fn holder(pool: &Pool, service: &str) -> (i32, String) {
    let row = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT pid, query FROM pg_locks JOIN pg_stat_activity USING (pid) \
             WHERE locktype = 'advisory' AND classid = 3 \
               AND objid::bigint = (hashtext($1)::bigint & 4294967295)",
            &[&service],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

/// A subscriber that stops, between or during its writes, and later goes on.
#[tokio::test]
async fn a_subscriber_that_stops_responding_loses_its_stream() {
    let src = "did:plc:labels-frozen";
    let pool = pool(src).await;
    let brief = Limits {
        idle: Duration::from_millis(50),
        ..Limits::default()
    };
    for begun in [false, true] {
        save_cursor(&pool, src, 5).await;
        let mut frozen = claimed_within(&pool, src, &brief).await;
        if begun {
            frozen.client.batch_execute("BEGIN").await.unwrap();
            frozen
                .client
                .execute(
                    "UPDATE sub_state SET cursor = 6 WHERE service = $1",
                    &[&src],
                )
                .await
                .unwrap();
        }
        let mut next = claimed(&pool, src).await;
        let late = [event(6, vec![label(src, None, "!takedown", true)])];
        frozen.store(&late).await.unwrap_err();
        assert_eq!((next.received(), saved_cursor(&pool, src).await), (5, 5));
        let again = [event(6, vec![label(src, None, "!takedown", false)])];
        next.store(&again).await.unwrap();
        assert_eq!(applying(&pool, src).await, pairs(&[("", "!takedown")]));
    }
}

#[tokio::test]
async fn a_quiet_subscriber_keeps_its_stream() {
    let src = "did:plc:labels-quiet";
    let pool = pool(src).await;
    let mut stream = claimed(&pool, src).await;
    let (_, before) = holder(&pool, src).await;
    stream.keep(Duration::from_secs(3600)).await.unwrap();
    assert_eq!(holder(&pool, src).await.1, before);
    stream.keep(Duration::ZERO).await.unwrap();
    assert_eq!(holder(&pool, src).await.1, "SELECT 1");
}

#[tokio::test]
async fn a_claim_changes_only_its_own_session() {
    let src = "did:plc:labels-settings";
    let pool = pool(src).await;
    let limits = Limits {
        statement: Duration::from_millis(100),
        ..Limits::default()
    };
    let names = [
        "idle_session_timeout",
        "idle_in_transaction_session_timeout",
        "statement_timeout",
    ];
    let settings = async |client: &deadpool_postgres::ClientWrapper| {
        let mut settings: Vec<String> = Vec::new();
        for name in names {
            let sql = "SELECT current_setting($1)";
            settings.push(client.query_one(sql, &[&name]).await.unwrap().get(0));
        }
        settings
    };
    let before = settings(&*pool.get().await.unwrap()).await;
    let mut stream = claimed_within(&pool, src, &limits).await;
    assert_eq!(settings(&stream.client).await, ["1min", "1min", "100ms"]);
    assert_eq!(settings(&*pool.get().await.unwrap()).await, before);

    // A write that cannot go on ends, and leaves nothing behind.
    save_cursor(&pool, src, 5).await;
    let mut other = pool.get().await.unwrap();
    let txn = other.transaction().await.unwrap();
    txn.execute(
        "SELECT 1 FROM sub_state WHERE service = $1 FOR UPDATE",
        &[&src],
    )
    .await
    .unwrap();
    let blocked = [event(6, vec![label(src, None, "spam", false)])];
    let blocked = tokio::time::timeout(Duration::from_secs(10), stream.store(&blocked)).await;
    blocked.expect("the write has no limit").unwrap_err();
    txn.commit().await.unwrap();
    assert_eq!(saved_cursor(&pool, src).await, 5);
    assert_eq!(applying(&pool, src).await, []);
}

/// A server as old as one that has no `idle_session_timeout`.
#[tokio::test]
async fn a_stream_is_claimed_from_a_server_that_lacks_a_setting() {
    drop(tracing_subscriber::fmt().with_env_filter("info").try_init());
    let schema = "labels_old_server";
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned());
    let separator = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{separator}options=-csearch_path%3D{schema},pg_catalog");
    let pool = crate::config::create_pg_pool(&url, crate::config::pg_pool_config(2)).unwrap();
    pool.get()
        .await
        .unwrap()
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}; \
             CREATE TABLE {schema}.sub_state (service text PRIMARY KEY, cursor bigint NOT NULL); \
             CREATE VIEW {schema}.pg_settings AS SELECT * FROM pg_catalog.pg_settings \
               WHERE name <> 'idle_session_timeout';"
        ))
        .await
        .unwrap();
    let stream = Stream::claim(&pool, "did:plc:labels-old-server", &Limits::default())
        .await
        .unwrap()
        .unwrap();
    let shown = async |name: &str| -> String {
        let query = format!("SHOW {name}");
        let row = stream.client.query_one(&query, &[]).await;
        row.unwrap().get(0)
    };
    assert_eq!(shown("idle_session_timeout").await, "0");
    assert_ne!(shown("statement_timeout").await, "0");
}

#[tokio::test]
async fn a_setting_the_server_lacks_is_left_out() {
    let pool = pool("did:plc:labels-old-server").await;
    let client = Object::take(pool.get().await.unwrap());
    let settings = [
        ("not_a_setting", "1".to_owned()),
        ("statement_timeout", "1234".to_owned()),
    ];
    let unknown = configure(&client, &settings).await.unwrap();
    assert_eq!(unknown, ["not_a_setting"]);
    let row = client
        .query_one("SHOW statement_timeout", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "1234ms");
}

#[tokio::test]
async fn a_cursor_saved_under_another_name_is_taken_over() {
    let src = "did:plc:labels-renamed";
    let former = "https://labels-renamed/";
    let pool = pool(src).await;
    let cursors = async || -> Vec<(String, i64)> {
        let sql = "SELECT service, cursor FROM sub_state WHERE service = ANY($1) ORDER BY 1";
        let client = pool.get().await.unwrap();
        let rows = client
            .query(sql, &[&[src, former].as_slice()])
            .await
            .unwrap();
        rows.iter().map(|row| (row.get(0), row.get(1))).collect()
    };
    for (own, other, expected) in [
        (None, Some(7), 7),
        (Some(9), Some(7), 7),
        (Some(7), Some(9), 7),
        (Some(7), None, 7),
    ] {
        pool.get()
            .await
            .unwrap()
            .execute(
                "DELETE FROM sub_state WHERE service = ANY($1)",
                &[&[src, former].as_slice()],
            )
            .await
            .unwrap();
        for (service, cursor) in [(src, own), (former, other)] {
            if let Some(cursor) = cursor {
                save_cursor(&pool, service, cursor).await;
            }
        }
        let mut stream = claimed(&pool, src).await;
        stream.adopt_cursor(src).await.unwrap();
        stream.adopt_cursor(former).await.unwrap();
        assert_eq!(stream.received(), expected, "{own:?} {other:?}");
        assert_eq!(cursors().await, [(src.to_owned(), expected)]);

        // What follows the cursor is stored, whichever it was.
        let val = format!("{own:?} {other:?}");
        let next = [event(8, vec![label(src, None, &val, false)])];
        stream.store(&next).await.unwrap();
        assert!(applying(&pool, src).await.contains(&(String::new(), val)));
        assert_eq!(cursors().await, [(src.to_owned(), 8)]);
    }
}

#[tokio::test]
async fn a_claim_takes_no_connection_from_the_pool() {
    let src = "did:plc:labels-claim";
    let pool = pool(src).await;
    save_cursor(&pool, src, 5).await;
    let mut first = claimed(&pool, src).await;
    assert!(
        Stream::claim(&pool, src, &Limits::default())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(pool.status().size, 0);
    first.store(&[]).await.unwrap();
    assert_eq!(saved_cursor(&pool, src).await, 5);
}

#[tokio::test]
async fn a_negation_then_a_label_leaves_the_label() {
    let src = "did:plc:labels-reapply";
    let pool = pool(src).await;
    let events = [
        event(1, vec![label(src, None, "!takedown", true)]),
        event(2, vec![label(src, None, "!takedown", false)]),
    ];
    store(&pool, &events).await.unwrap();
    assert_eq!(applying(&pool, src).await, pairs(&[("", "!takedown")]));
}

#[tokio::test]
async fn an_unstorable_label_does_not_hold_up_the_rest() {
    let src = "did:plc:labels-long";
    let pool = pool(src).await;
    let labels = vec![
        label(src, None, &"x".repeat(3000), false),
        label(src, None, "nul\0led", false),
    ];
    store(&pool, &[event(1, labels)]).await.unwrap();
    assert_eq!(applying(&pool, src).await, pairs(&[("", "nulled")]));
    store(&pool, &[]).await.unwrap();
}

#[tokio::test]
async fn a_queued_label_stays_queued_until_it_is_stored() {
    let src = "did:plc:labels-queued";
    let pool = pool(src).await;
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned());
    let dir = tempfile::TempDir::with_prefix("label_test_").unwrap();
    let storage = crate::storage::Storage::new(Some(dir.path().join("db"))).unwrap();
    storage
        .enqueue_label_live(&event(1, vec![label(src, None, "spam", false)]))
        .unwrap();
    let storage = std::sync::Arc::new(storage);

    let nowhere = "postgresql://postgres@127.0.0.1:1/none";
    let failing = IndexerManager::new(storage.clone(), nowhere).unwrap();
    failing.process_next_label().await.unwrap_err();
    assert_eq!(storage.label_live_len().unwrap(), 1);

    let manager = IndexerManager::new(storage.clone(), &url).unwrap();
    assert!(manager.process_next_label().await.unwrap());
    assert!(!manager.process_next_label().await.unwrap());
    assert_eq!(storage.label_live_len().unwrap(), 0);
    assert_eq!(applying(&pool, src).await, pairs(&[("", "spam")]));

    storage.enqueue_label_live(&event(2, vec![])).unwrap();
    assert_eq!(manager.dequeue_prioritized_jobs().1.len(), 1);
    assert_eq!(storage.label_live_len().unwrap(), 0);
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn the_queue_loop_stores_what_is_queued_until_shutdown() {
    let src = "did:plc:labels-loop";
    let pool = pool(src).await;
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned());
    let dir = tempfile::TempDir::with_prefix("label_test_").unwrap();
    let storage =
        std::sync::Arc::new(crate::storage::Storage::new(Some(dir.path().join("db"))).unwrap());
    storage
        .enqueue_label_live(&event(1, vec![label(src, None, "spam", false)]))
        .unwrap();
    let manager = IndexerManager::new(storage.clone(), &url).unwrap();
    let stop = async {
        while storage.label_live_len().unwrap() > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        crate::SHUTDOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    };
    tokio::join!(manager.process_labels_loop(), stop);
    crate::SHUTDOWN.store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(applying(&pool, src).await, pairs(&[("", "spam")]));
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn the_queue_loop_keeps_a_label_it_cannot_store() {
    let dir = tempfile::TempDir::with_prefix("label_test_").unwrap();
    let storage =
        std::sync::Arc::new(crate::storage::Storage::new(Some(dir.path().join("db"))).unwrap());
    let src = "did:plc:labels-unreachable";
    storage
        .enqueue_label_live(&event(1, vec![label(src, None, "spam", false)]))
        .unwrap();
    let nowhere = "postgresql://postgres@127.0.0.1:1/none";
    let manager = IndexerManager::new(storage.clone(), nowhere).unwrap();
    let stop = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        crate::SHUTDOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    };
    tokio::join!(manager.process_labels_loop(), stop);
    crate::SHUTDOWN.store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(storage.label_live_len().unwrap(), 1);
}

#[test]
#[serial_test::serial(shutdown_flag)]
fn every_processor_stops_at_shutdown() {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned());
    let dir = tempfile::TempDir::with_prefix("label_test_").unwrap();
    let storage =
        std::sync::Arc::new(crate::storage::Storage::new(Some(dir.path().join("db"))).unwrap());
    let manager = IndexerManager::new(storage, &url).unwrap();
    crate::SHUTDOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    let stopped = manager.run();
    crate::SHUTDOWN.store(false, std::sync::atomic::Ordering::Relaxed);
    stopped.unwrap();
}
