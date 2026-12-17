//! Label events against a live Postgres (`DATABASE_URL`).

use super::IndexerManager;
use super::labels::store;
use crate::types::{Label, LabelEvent};
use deadpool_postgres::Pool;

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
            store(&pool, run, None).await.unwrap();
        }
        assert_eq!(applying(&pool, src).await, expected, "{size} at a time");
    }
}

#[tokio::test]
async fn a_negation_then_a_label_leaves_the_label() {
    let src = "did:plc:labels-reapply";
    let pool = pool(src).await;
    let events = [
        event(1, vec![label(src, None, "!takedown", true)]),
        event(2, vec![label(src, None, "!takedown", false)]),
    ];
    store(&pool, &events, None).await.unwrap();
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
    store(&pool, &[event(1, labels)], None).await.unwrap();
    assert_eq!(applying(&pool, src).await, pairs(&[("", "nulled")]));
    store(&pool, &[], None).await.unwrap();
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
